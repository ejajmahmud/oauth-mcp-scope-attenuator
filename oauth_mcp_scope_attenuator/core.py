"""RFC 8707 resource-bound OAuth 2.1 scope attenuation and HMAC-SHA256 JWT minting."""
import base64
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Optional, Set
from urllib.parse import urlparse


class ScopeAttenuationError(ValueError):
    """Raised when token attenuation, audience binding, or verification fails."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def validate_rfc8707_resource(uri: str, allow_localhost: bool = False) -> str:
    """Validate RFC 8707 Section 2 target resource URI (absolute URI without fragment)."""
    if not isinstance(uri, str) or not uri.strip():
        raise ScopeAttenuationError("RFC 8707 resource URI must be non-empty")
    parsed = urlparse(uri.strip())
    if parsed.fragment:
        raise ScopeAttenuationError(f"RFC 8707 resource URI must not contain a fragment: {uri!r}")
    if parsed.scheme == "https" and parsed.netloc:
        return uri.strip()
    if allow_localhost and parsed.scheme == "http" and (parsed.hostname in {"localhost", "127.0.0.1"}):
        return uri.strip()
    raise ScopeAttenuationError(f"RFC 8707 resource URI must be an absolute https:// URI: {uri!r}")


@dataclass(frozen=True)
class OAuthTokenContext:
    subject: str
    issuer: str
    scopes: Set[str]
    audiences: Set[str]
    expires_at: int
    jti: str
    delegation_depth: int = 0


@dataclass(frozen=True)
class McpServerPolicy:
    server_id: str
    resource_uri: str
    allowed_scopes: Set[str]
    tool_scope_map: Dict[str, Set[str]]
    max_ttl_seconds: int = 300
    max_delegation_depth: int = 2

    def __post_init__(self) -> None:
        validate_rfc8707_resource(self.resource_uri)
        if self.max_ttl_seconds <= 0:
            raise ScopeAttenuationError("max_ttl_seconds must be positive")


@dataclass(frozen=True)
class AttenuatedTokenResult:
    compact_jwt: str
    resource_uri: str
    attenuated_scopes: FrozenSet[str]
    expires_at: int
    claims: Dict[str, Any]


class ScopeAttenuator:
    """Attenuates parent OAuth 2.1 tokens to least-privilege MCP server tokens."""

    def __init__(
        self,
        signing_secret: bytes,
        issuer: str = "agent-sts.internal",
        gateway_audience: str = "mcp-gateway",
    ) -> None:
        if not isinstance(signing_secret, (bytes, bytearray)) or len(signing_secret) < 16:
            raise ScopeAttenuationError("signing_secret must be at least 16 bytes")
        self._secret = bytes(signing_secret)
        self.issuer = issuer
        self.gateway_audience = gateway_audience

    def _sign_jwt(self, claims: Dict[str, Any]) -> str:
        header = {"alg": "HS256", "typ": "at+jwt"}
        h_seg = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        p_seg = _b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{h_seg}.{p_seg}".encode("ascii")
        sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        return f"{h_seg}.{p_seg}.{_b64url_encode(sig)}"

    def attenuate(
        self,
        token: OAuthTokenContext,
        policy: McpServerPolicy,
        tool_name: str,
        requested_scopes: Optional[Set[str]] = None,
        now: Optional[int] = None,
    ) -> AttenuatedTokenResult:
        current_ts = int(time.time()) if now is None else now
        if token.expires_at <= current_ts:
            raise ScopeAttenuationError("Parent OAuth token is expired")
        if token.delegation_depth >= policy.max_delegation_depth:
            raise ScopeAttenuationError(
                f"Delegation depth {token.delegation_depth} reaches limit {policy.max_delegation_depth}"
            )

        resource = validate_rfc8707_resource(policy.resource_uri)
        if resource not in token.audiences and self.gateway_audience not in token.audiences:
            raise ScopeAttenuationError(
                f"Parent token audiences {sorted(token.audiences)} not authorized for {resource!r}"
            )

        if tool_name not in policy.tool_scope_map:
            raise ScopeAttenuationError(f"Tool {tool_name!r} is not mapped in policy for {policy.server_id!r}")

        tool_required = set(policy.tool_scope_map[tool_name])
        if requested_scopes is not None:
            escalation = set(requested_scopes) - set(token.scopes)
            if escalation:
                raise ScopeAttenuationError(f"Scope escalation denied: {sorted(escalation)}")
            effective = set(token.scopes) & set(policy.allowed_scopes) & tool_required & set(requested_scopes)
        else:
            effective = set(token.scopes) & set(policy.allowed_scopes) & tool_required

        if not tool_required.issubset(effective) or not effective:
            missing = sorted(tool_required - effective)
            raise ScopeAttenuationError(
                f"Insufficient attenuated scopes for tool {tool_name!r}: missing {missing}"
            )

        clamped_exp = min(token.expires_at, current_ts + policy.max_ttl_seconds)
        claims = {
            "iss": self.issuer,
            "sub": token.subject,
            "aud": [resource],
            "scope": " ".join(sorted(effective)),
            "iat": current_ts,
            "exp": clamped_exp,
            "jti": str(uuid.uuid4()),
            "tool": tool_name,
            "act": {"sub": token.subject, "parent_jti": token.jti, "depth": token.delegation_depth + 1},
        }
        compact = self._sign_jwt(claims)
        return AttenuatedTokenResult(
            compact_jwt=compact,
            resource_uri=resource,
            attenuated_scopes=frozenset(effective),
            expires_at=clamped_exp,
            claims=claims,
        )

    def verify_attenuated_token(
        self,
        compact_jwt: str,
        expected_resource: str,
        now: Optional[int] = None,
    ) -> Dict[str, Any]:
        parts = compact_jwt.split(".")
        if len(parts) != 3:
            raise ScopeAttenuationError("Malformed compact JWT")
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        try:
            actual_sig = _b64url_decode(parts[2])
            claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        except Exception as exc:
            raise ScopeAttenuationError(f"Invalid JWT encoding: {exc}") from exc

        if not hmac.compare_digest(expected_sig, actual_sig):
            raise ScopeAttenuationError("Invalid JWT HMAC signature")

        current_ts = int(time.time()) if now is None else now
        if int(claims.get("exp", 0)) <= current_ts:
            raise ScopeAttenuationError("Attenuated token has expired")
        if expected_resource not in (claims.get("aud") or []):
            raise ScopeAttenuationError(f"Token audience {claims.get('aud')} does not match {expected_resource!r}")
        return claims
