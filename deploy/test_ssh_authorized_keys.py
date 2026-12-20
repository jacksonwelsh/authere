import io
import json
import unittest
from contextlib import redirect_stdout, redirect_stderr
from email.message import Message
from types import SimpleNamespace
from unittest.mock import mock_open, patch

import ssh_authorized_keys as helper


class SshHelperTests(unittest.TestCase):
    config = {"origin": "https://auth.example.com:8443", "token": "secret"}
    args = ["deploy", "ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAIL08DqMihGzb4vG20AMRwZbmLSmZfsM5NlYuG7aPM2VK"]

    def setUp(self):
        patcher = patch.object(helper.http.client, "HTTPSConnection")
        self.https = patcher.start()
        self.addCleanup(patcher.stop)
        self.response = self.https.return_value.getresponse.return_value
        self.response.headers = Message()
        self.response.headers["content-type"] = "application/json; charset=utf-8"
        self.response.status = 200
        self.response.read.return_value = json.dumps({
            "user_id": "019cf45d-10e9-727a-b1a2-362de9330e48",
            "username": "alice", "roles": ["user"],
        })

    def run_helper(self, args, config):
        out, err = io.StringIO(), io.StringIO()
        with patch("builtins.open", mock_open(read_data=json.dumps(config))), redirect_stdout(out), redirect_stderr(err):
            status = helper.main(args)
        self.assertNotIn("secret", err.getvalue())
        return status, out.getvalue()

    def test_offers_and_emits_only_sshd_key(self):
        key = " ".join(self.args[1:])
        self.assertEqual(self.run_helper(self.args, self.config), (0, key + "\n"))
        self.https.assert_called_once_with("auth.example.com", 8443, timeout=5)
        self.https.return_value.request.assert_called_once_with(
            "POST", "/api/ssh/authorize",
            body=json.dumps({"username": "deploy", "public_key": key}),
            headers={"Authorization": "Bearer secret", "Content-Type": "application/json"},
        )

    def test_no_key_on_denial_redirect_error_or_malformed_response(self):
        for status in (403, 401, 302, 500):
            self.response.status = status
            self.assertEqual(self.run_helper(self.args, self.config), (0 if status == 403 else 1, ""))
        self.response.status = 200
        self.response.read.return_value = b"{}"
        self.assertEqual(self.run_helper(self.args, self.config), (1, ""))
        self.https.side_effect = TimeoutError()
        self.assertEqual(self.run_helper(self.args, self.config), (1, ""))

    def test_allowlist_is_checked_against_the_live_account_for_every_offer(self):
        config = dict(self.config, auto_accounts={"deploy": 1003, "root": 1003})
        local = SimpleNamespace(pw_name="deploy", pw_uid=1003, pw_gid=1003)
        with patch.object(helper.pwd, "getpwnam", return_value=local) as lookup:
            def assertion():
                self.run_helper(self.args, config)
                return json.loads(self.https.return_value.request.call_args.kwargs["body"]).get("auto_mapping")
            self.assertEqual(assertion(), "ssh_allowlisted")
            self.assertFalse(helper.allowlisted(config, "root"))
            self.assertFalse(helper.allowlisted(config, "DEPLOY"))
            local.pw_uid = 0
            self.assertIsNone(assertion())
            local.pw_uid = 1004
            self.assertIsNone(assertion())
            local.pw_uid, local.pw_gid = 1003, 0
            self.assertIsNone(assertion())
            lookup.side_effect = KeyError
            self.assertIsNone(assertion())

    def test_plaintext_and_injected_lines_are_rejected_before_connecting(self):
        self.assertEqual(self.run_helper(self.args, dict(self.config, origin="http://auth.example.com")), (1, ""))
        self.assertEqual(self.run_helper(["deploy", "ssh-ed25519", "AAAA\nAAAA"], self.config), (0, ""))
        self.https.assert_not_called()
