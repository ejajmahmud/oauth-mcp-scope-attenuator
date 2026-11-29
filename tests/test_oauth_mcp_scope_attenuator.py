import io
import json
import unittest
from contextlib import redirect_stdout
from oauth_mcp_scope_attenuator import (
    McpServerPolicy,
    OAuthTokenContext,
    ScopeAttenuationError,
    ScopeAttenuator,
    validate_rfc8707_resource,
)
from oauth_mcp_scope_attenuator.cli import main as cli_main


class TestOauthMcpScopeAttenuator(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000
        self.sts = ScopeAttenuator(signing_secret=b"secret-signing-key-32-bytes-long")
        self.policy = McpServerPolicy(
            server_id="docs-mcp",
            resource_uri="https://mcp.example.com/docs",
            allowed_scopes={"docs:read", "docs:write"},
            tool_scope_map={"search": {"docs:read"}, "publish": {"docs:read", "docs:write"}},
            max_ttl_seconds=120,
            max_delegation_depth=2,
        )

    def test_attenuates_scopes_clamps_ttl_and_verifies_jwt(self):
        tok = OAuthTokenContext("u1", "idp", {"docs:read", "docs:write", "billing:admin"}, {"mcp-gateway"}, self.now + 3600, "j1")
        res = self.sts.attenuate(tok, self.policy, tool_name="search", now=self.now)
        self.assertEqual(res.attenuated_scopes, frozenset({"docs:read"}))
        self.assertEqual(res.expires_at, self.now + 120)
        claims = self.sts.verify_attenuated_token(res.compact_jwt, "https://mcp.example.com/docs", now=self.now + 10)
        self.assertEqual(claims["scope"], "docs:read")
        self.assertEqual(claims["act"]["depth"], 1)

    def test_cross_server_replay_and_wrong_audience_rejected(self):
        tok = OAuthTokenContext("u1", "idp", {"docs:read"}, {"https://mcp.example.com/other"}, self.now + 600, "j2")
        with self.assertRaises(ScopeAttenuationError):
            self.sts.attenuate(tok, self.policy, tool_name="search", now=self.now)

        good_tok = OAuthTokenContext("u1", "idp", {"docs:read"}, {"mcp-gateway"}, self.now + 600, "j3")
        res = self.sts.attenuate(good_tok, self.policy, tool_name="search", now=self.now)
        with self.assertRaises(ScopeAttenuationError):
            self.sts.verify_attenuated_token(res.compact_jwt, "https://mcp.example.com/other", now=self.now)

    def test_scope_escalation_and_delegation_depth_rejected(self):
        tok = OAuthTokenContext("u1", "idp", {"docs:read"}, {"mcp-gateway"}, self.now + 600, "j4")
        with self.assertRaises(ScopeAttenuationError):
            self.sts.attenuate(tok, self.policy, tool_name="search", requested_scopes={"docs:write"}, now=self.now)
        deep = OAuthTokenContext("u1", "idp", {"docs:read"}, {"mcp-gateway"}, self.now + 600, "j5", delegation_depth=2)
        with self.assertRaises(ScopeAttenuationError):
            self.sts.attenuate(deep, self.policy, tool_name="search", now=self.now)

    def test_rfc8707_rejects_fragments_and_http(self):
        with self.assertRaises(ScopeAttenuationError):
            validate_rfc8707_resource("https://mcp.example.com/docs#frag")
        with self.assertRaises(ScopeAttenuationError):
            validate_rfc8707_resource("http://mcp.example.com/docs")

    def test_cli_demo_succeeds(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["attenuated_scopes"], ["repo:read"])
        self.assertEqual(out["ttl_seconds"], 120)


if __name__ == "__main__":
    unittest.main()
