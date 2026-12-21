"""Credential isolation at the gateway's subset of the OWL HTTP client."""
from io import BytesIO
from pathlib import Path
import sys
import unittest
import urllib.error
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "owl"))
import owl_core as oc


class GatewayClientTests(unittest.TestCase):
    @patch("urllib.request.urlopen")
    def test_denied_request_does_not_retry_with_another_identity(self, send):
        api = oc.Api("https://owl.example/api")
        api.cfg["token"] = "test-session"
        send.side_effect = urllib.error.HTTPError(api.base, 401, "Unauthorized", {}, BytesIO(b"{}"))
        self.assertEqual(api.call("GET", "/auth/me"), (401, {}))
        send.assert_called_once()
        request = send.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer test-session")
        self.assertEqual(request.get_header("X-owl-wrap-reader"), oc.WRAP_READER_VERSION)
        self.assertEqual(oc.Api(api.base).cfg, {})

    @patch("urllib.request.urlopen")
    def test_relay_uses_only_connect_authorization(self, send):
        api = oc.Api("https://owl.example/api")
        api.cfg["token"] = "unrelated"
        reply = BytesIO(b"{}")
        reply.status, reply.headers = 200, {}
        send.return_value = reply
        header = {"Authorization": "Bearer test-connect"}
        self.assertEqual(api.raw("POST", "/connect/relay", {}, auth=False, extra_headers=header,
                                 max_response_bytes=2), (200, {}, b"{}"))
        self.assertEqual(send.call_args.args[0].get_header("Authorization"), header["Authorization"])

    @patch("urllib.request.urlopen")
    def test_no_owner_token_on_code_exchange(self, send):
        api = oc.Api("https://owl.example/api")
        api.cfg["token"] = "unrelated"
        reply = BytesIO(b"{}")
        reply.status, reply.headers = 200, {}
        send.return_value = reply
        api.call("POST", "/connect/token", {}, auth=False, retries=False)
        self.assertFalse(send.call_args.args[0].has_header("Authorization"))


if __name__ == "__main__":
    unittest.main()
