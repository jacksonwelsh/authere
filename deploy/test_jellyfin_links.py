import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch
from uuid import uuid4

import jellyfin_links as helper


def response(data, status=200):
    reply = io.BytesIO(json.dumps(data).encode())
    reply.status = status
    return reply


class JellyfinLinkTests(unittest.TestCase):
    def setUp(self):
        self.args = ["--server", "http://127.0.0.1:8096", "--issuer", "https://id.example"]
        self.user, self.subject = uuid4(), uuid4()
        self.match = {"subject": self.subject.hex, "user_id": self.user.hex, "username": "alice"}
        self.data = {"api_key": "test-key", "matches": [self.match]}
        self.users = [{"Id": self.user.hex, "Name": "existing-alias",
                       "Policy": {"IsDisabled": False, "AuthenticationProviderId": helper.LDAP}}]
        self.link = {"ProviderId": "authere", "Issuer": self.args[3], "Subject": str(self.subject),
                     "JellyfinUserId": str(self.user), "Source": "integration", "Provisioned": False}
        self.other = dict(self.link, ProviderId="other", Subject="opaque", Source="admin")
        http = patch.object(helper.http.client, "HTTPConnection")
        self.conn = http.start().return_value
        self.addCleanup(http.stop)

    def invoke(self, *responses, apply=True, status=0):
        self.conn.getresponse.side_effect = responses
        self.conn.request.reset_mock()
        output = io.StringIO()
        with patch("sys.stdin", io.StringIO(json.dumps(self.data))), redirect_stdout(output), redirect_stderr(output):
            result = helper.main(self.args + (["--apply"] if apply else []))
        self.assertEqual(result, status, output.getvalue())
        for secret in ("alice", "existing-alias", "test-key", "body-secret", self.user.hex,
                       str(self.user), self.subject.hex, str(self.subject)):
            self.assertNotIn(secret, output.getvalue())
        return [call for call in self.conn.request.call_args_list if call.args[0] == "POST"]

    def test_preview_apply_and_repeat(self):
        self.assertFalse(self.invoke(response(self.users), response([self.other]), apply=False))
        for status in (201, 200):
            posts = self.invoke(response(self.users), response([self.other]), response(None, status),
                                response(self.users), response([self.link, self.other]))
            self.assertEqual(len(posts), 1)
            self.assertEqual(posts[0].args, ("POST", "/sso/admin/links"))
            self.assertEqual(posts[0].kwargs["headers"]["Authorization"], 'MediaBrowser Token="test-key"')
            self.assertEqual(json.loads(posts[0].kwargs["body"]), {
                "Provider": "authere", "Issuer": self.args[3], "Username": "alice",
                "Subject": str(self.subject), "UserId": str(self.user),
            })
        self.assertFalse(self.invoke(response(self.users), response([self.link]),
                                     response(self.users), response([self.link])))

    def test_invalid_or_duplicate_input_fails_before_network(self):
        for field in ("subject", "user_id", "username"):
            duplicate = {"subject": uuid4().hex, "user_id": uuid4().hex, "username": "bob"}
            duplicate[field] = self.match[field].upper()
            self.data["matches"] = [self.match, duplicate]
            self.invoke(status=1)
            self.data["matches"] = [dict(self.match, **{field: ""})]
            self.invoke(status=1)
        self.data["matches"] = []
        self.invoke(status=1)
        self.conn.request.assert_not_called()

    def test_no_write_to_missing_disabled_or_local_user(self):
        self.assertFalse(self.invoke(response([]), response([]), status=1))
        for change in ({"IsDisabled": True}, {"AuthenticationProviderId": "local"}):
            row = self.users[0]
            users = [dict(row, Policy=dict(row["Policy"], **change))]
            self.assertFalse(self.invoke(response(users), response([]), status=1))

    def test_conflicts_abort_before_writing(self):
        for change in ({"Subject": str(uuid4())}, {"JellyfinUserId": str(uuid4())},
                       {"Issuer": "https://other.example"}, {"Provisioned": True}):
            links = [dict(self.link, **change)]
            self.assertFalse(self.invoke(response(self.users), response(links), status=1))

    def test_readback_checks_policy_unrelated_links_and_new_links(self):
        for users, links in ((self.users, [self.link]), (self.users, [self.other]),
                             ([dict(self.users[0], Policy={})], [self.other, self.link])):
            posts = self.invoke(response(self.users), response([self.other]), response(None, 201),
                                response(users), response(links), status=1)
            self.assertEqual(len(posts), 1)

    def test_reject_remote_http_redirects_and_no_automatic_retries(self):
        for code in (302, 307, 409):
            posts = self.invoke(response(self.users), response([]), response("body-secret", code), status=1)
            self.assertEqual(len(posts), 1)
        for url in ("http://remote.example", "https://user@server", "http://127.0.0.1:8096/a"):
            self.args[1] = url
            self.invoke(status=1)
            self.conn.request.assert_not_called()
