#!/usr/bin/python3 -I
"""OpenSSH AuthorizedKeysCommand for Authere. Arguments are %u %t %k."""
import http.client
import json
import pwd
import re
import sys
from contextlib import closing
from urllib.parse import urlsplit
from uuid import UUID


CONFIG = "/etc/authere/ssh.json"


def allowlisted(config, account):
    # The operator pins a specific local identity. Recheck it on every offer,
    # so removing a name or recreating a login under another UID revokes access.
    accounts = config.get("auto_accounts", {})
    uid = accounts.get(account) if isinstance(accounts, dict) else None
    if type(uid) is not int or not 1000 <= uid <= 60000 or account.lower() == "root":
        return False
    try:
        local = pwd.getpwnam(account)
    except KeyError:
        return False
    return local.pw_name == account and local.pw_uid == uid and local.pw_gid != 0


def authorize(config, account, algorithm, data):
    # Only emit the single key offered by sshd. Never forward server-supplied
    # text, comments or authorized_keys options to the SSH daemon.
    if not re.fullmatch(r"[A-Za-z0-9@._+-]+", algorithm) or not re.fullmatch(
        r"[A-Za-z0-9+/]+={0,2}", data
    ):
        return None
    origin = urlsplit(config["origin"])
    if (origin.scheme != "https" or not origin.hostname or origin.username is not None
            or origin.path not in ("", "/") or origin.query or origin.fragment):
        raise ValueError("Expected HTTPS origin")
    key = f"{algorithm} {data}"
    offer = {"username": account, "public_key": key}
    if allowlisted(config, account):
        offer["auto_mapping"] = "ssh_allowlisted"
    # Direct verified TLS connection. Never follow a redirect with the token.
    with closing(http.client.HTTPSConnection(origin.hostname, origin.port, timeout=5)) as conn:
        conn.request(
            "POST", "/api/ssh/authorize",
            body=json.dumps(offer),
            headers={
                "Authorization": "Bearer " + config["token"],
                "Content-Type": "application/json",
            },
        )
        response = conn.getresponse()
        if response.status == 403:
            return None
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise ValueError("Unexpected response")
        owner = json.loads(response.read(65536))
        UUID(owner["user_id"])
        return key


def main(args):
    try:
        with open(CONFIG, encoding="utf-8") as source:
            config = json.load(source)
        key = authorize(config, *args)
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        print("Authere SSH authorization failed. Check the host configuration and service.", file=sys.stderr)
        return 1
    if key:
        print(key)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
