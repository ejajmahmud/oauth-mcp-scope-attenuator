"""CLI for OAuth MCP Scope Attenuator."""
import argparse
import json
import time
from typing import List, Optional
from .core import McpServerPolicy, OAuthTokenContext, ScopeAttenuator


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Downscope OAuth 2.1 tokens for remote MCP servers (RFC 8707)")
    parser.add_argument("--resource", default="https://mcp.example.com/github", help="Target RFC 8707 resource URI")
    parser.add_argument("--tool", default="read_pr", help="Target MCP tool name")
    parser.add_argument("--scopes", default="repo:read,repo:write,admin:org", help="Comma-separated parent token scopes")
    parser.add_argument("--ttl", type=int, default=120, help="Max attenuated TTL seconds")
    parser.add_argument("--demo", action="store_true", help="Run demo token attenuation and verification")
    args = parser.parse_args(argv)

    now = int(time.time())
    sts = ScopeAttenuator(signing_secret=b"0123456789abcdef0123456789abcdef")
    parent = OAuthTokenContext(
        subject="user:ejaj",
        issuer="https://idp.example.com",
        scopes={s.strip() for s in args.scopes.split(",") if s.strip()},
        audiences={"mcp-gateway"},
        expires_at=now + 3600,
        jti="parent-jti-1",
    )
    policy = McpServerPolicy(
        server_id="github-mcp",
        resource_uri=args.resource,
        allowed_scopes={"repo:read", "repo:write"},
        tool_scope_map={"read_pr": {"repo:read"}, "merge_pr": {"repo:read", "repo:write"}},
        max_ttl_seconds=args.ttl,
    )
    res = sts.attenuate(parent, policy, tool_name=args.tool, now=now)
    verified = sts.verify_attenuated_token(res.compact_jwt, expected_resource=args.resource, now=now)
    print(json.dumps({
        "resource_uri": res.resource_uri,
        "attenuated_scopes": sorted(res.attenuated_scopes),
        "ttl_seconds": res.expires_at - now,
        "verified_aud": verified["aud"],
        "jwt_preview": res.compact_jwt[:40] + "...",
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
