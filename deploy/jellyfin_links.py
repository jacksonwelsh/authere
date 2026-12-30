#!/usr/bin/env python3
"""Prelink confirmed Authere identities to existing Jellyfin LDAP users.

Read {"api_key":"...", "matches":[{"subject":"...", "username":"...", "user_id":"..."}]}
from stdin. Subject is the Authere UUID, username is the Authere login, and user_id
is the retained Jellyfin UUID. Dry run by default. No accounts are created or renamed.
"""
import argparse
import http.client
import json
import re
import sys
from contextlib import closing
from urllib.parse import urlsplit
from uuid import UUID

LDAP = "Jellyfin.Plugin.LDAP_Auth.LdapAuthenticationProviderPlugin"
LINKS = "/sso/admin/links"


class ImportFailed(Exception):
    """Only fixed messages and counts are safe to display."""


def origin(value):
    url = urlsplit(value)
    if (not url.hostname or url.username is not None or url.path not in ("", "/")
            or url.query or url.fragment or url.port == 0
            or (url.scheme != "https" and not (
                url.scheme == "http" and url.hostname in ("127.0.0.1", "::1")
            ))):
        raise ImportFailed("Expected an HTTPS origin or an HTTP loopback address.")
    return url


def canonical(value):
    uid = UUID(value)
    if not uid.int or value.lower() not in (str(uid), uid.hex):
        raise ImportFailed("Invalid account UUID.")
    return str(uid)


def request(server, key, path, body=None):
    # http.client never follows redirects or forwards the API key to a proxy.
    cls = http.client.HTTPSConnection if server.scheme == "https" else http.client.HTTPConnection
    headers = {"Authorization": f'MediaBrowser Token="{key}"', "Content-Type": "application/json"}
    with closing(cls(server.hostname, server.port, timeout=15)) as conn:
        if body is None:
            conn.request("GET", path, headers=headers)
        else:
            conn.request("POST", path, headers=headers, body=json.dumps(body))
        response = conn.getresponse()
        if response.status not in ((200,) if body is None else (200, 201)):
            raise ImportFailed(f"Jellyfin returned HTTP {response.status}. Check links before retrying.")
        if body is None:
            data = json.load(response)
            if not isinstance(data, list):
                raise ImportFailed("Expected a Jellyfin list response.")
            return data


def inventory(server, key):
    users = {}
    for row in request(server, key, "/Users"):
        user = canonical(row["Id"])
        if user in users:
            raise ImportFailed("Ambiguous Jellyfin user inventory.")
        users[user] = (row["Name"], row["Policy"])
    links = set()
    for row in request(server, key, LINKS):
        link = (row["ProviderId"].lower(), row["Issuer"], row["Subject"],
                canonical(row["JellyfinUserId"]), row["Source"], row["Provisioned"])
        if link in links or type(row["Provisioned"]) is not bool:
            raise ImportFailed("Invalid Jellyfin link inventory.")
        links.add(link)
    return users, links


def run(args, data):
    server = origin(args.server)
    origin(args.issuer)
    key, matches = data["api_key"], data["matches"]
    if not re.fullmatch(r"[a-zA-Z0-9._~-]+", key) or not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?", args.provider):
        raise ImportFailed("Invalid API key or provider.")
    if not isinstance(matches, list) or not matches:
        raise ImportFailed("Expected a nonempty list of confirmed matches.")
    wanted = {}
    provider = args.provider
    for match in matches:
        subject, user = canonical(match["subject"]), canonical(match["user_id"])
        name = match["username"].strip()
        if not name or name != match["username"]:
            raise ImportFailed("Invalid Authere username.")
        wanted[provider, args.issuer, subject, user, "integration", False] = name
    subjects = {link[2] for link in wanted}
    targets = {link[3] for link in wanted}
    logins = {name.casefold() for name in wanted.values()}
    if any(len(group) != len(matches) for group in (subjects, targets, logins)):
        raise ImportFailed("Expected one-to-one matches. Found a duplicate.")

    users, links = inventory(server, key)
    for user in targets:
        if user not in users:
            raise ImportFailed("Jellyfin user missing.")
        policy = users[user][1]
        if policy["IsDisabled"] is not False or policy["AuthenticationProviderId"] != LDAP:
            raise ImportFailed("Target must be an enabled LDAP user.")
    for link in links - wanted.keys():
        slug, issuer, subject, user, _, _ = link
        if slug == provider and (user in targets or (issuer == args.issuer and subject in subjects)):
            raise ImportFailed("Conflicting provider link. No changes made.")

    pending = wanted.keys() - links
    print(f"Matched {len(wanted)}, existing {len(wanted) - len(pending)}, pending {len(pending)}.")
    if not args.apply:
        print("Dry run. No changes made.")
        return
    for link in sorted(pending):
        request(server, key, LINKS, {
            "Provider": args.provider, "Issuer": args.issuer, "Subject": link[2],
            "UserId": link[3], "Username": wanted[link],
        })
    if inventory(server, key) != (users, links | pending):
        raise ImportFailed("Verification failed. Check users and provider links before retrying.")
    print(f"Verified {len(wanted)} links. User names and policies unchanged.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--server", required=True)
    parser.add_argument("--issuer", required=True)
    parser.add_argument("--provider", default="authere")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    try:
        run(args, json.load(sys.stdin))
    except ImportFailed as exc:
        print(exc, file=sys.stderr)
        return 1
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        print("Import failed. Check input, connectivity and existing links before retrying.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
