# Authere

Authentication and authorization software for web services.

Authere is a small Rust auth service intended to replace [Authentik](https://goauthentik.io) in a homelab. It's a single binary with an embedded UI on top of SQLite, with no external services to run. Current capabilities:

- **Forward auth** for Caddy, with redirect-to-login and per-app role requirements
- **OIDC provider** with discovery, JWKS, authorization code + PKCE, and end-session
- **Jellyfin** browser sign-in over OIDC and LDAP for native clients
- **TOTP** as a second factor
- **Passkeys** for passwordless, phishing-resistant sign-in that satisfies MFA
- **SSH authorization** with self-service keys, per-server tokens, account mappings and roles
- **Audit log** with an admin UI

The server is Axum + SQLx + SQLite. The UI is Svelte, compiled into the release binary.

## Building

Requires Rust (stable), Node 20+, and OpenSSL development libraries
(`pkg-config libssl-dev` on Debian/Ubuntu, `openssl@3` via Homebrew on macOS).

```sh
cd ui && npm install && npm run build
cd ../server && cargo build --release
```

In release builds, `build.rs` runs `npm run build` automatically. The manual UI build above is only needed once when working on the server in debug mode. Output is `server/target/release/authere_server`.

## Running locally

The server needs a SQLite file and a key-encryption secret. The defaults are fine for development:

```sh
export AUTHERE_KEY_SECRET=$(openssl rand -hex 32)
export DATABASE_URL=sqlite:./data.db

./authere_server init-admin --username admin --password <password>
./authere_server serve
```

`init-admin` refuses to run if an admin already exists. After that, everything is managed through the web UI at <http://localhost:3000>. In debug builds, Swagger lives at `/docs`.

### Usernames

Usernames are case-insensitive for sign-in and uniqueness, including LDAP binds.
Authere preserves the spelling entered at signup or during a profile edit for display.
Passwords remain case-sensitive.

Before upgrading, run this query to find usernames that differ only by case.
Rename any conflicting accounts first. If conflicts remain, startup stops
and leaves both accounts intact.

```sql
SELECT group_concat(username) FROM users
GROUP BY username COLLATE NOCASE HAVING count(*) > 1;
```

### Configuration

LDAP, session expiry, and invitations are all configured at runtime through the admin UI. The handful of things that need to be set as env vars:

- `AUTHERE_KEY_SECRET`: 32 hex bytes, used to encrypt the JWT signing key at rest
- `AUTHERE_SSH_LOOKUP_TOKEN`: optional shared secret for SSH key lookup. Leave unset to disable lookup.
- `DATABASE_URL`: SQLite connection string (default `sqlite:./data.db`)
- `AUTHERE_BIND_ADDR`: listen address (default `0.0.0.0:3000`)
- `AUTHERE_ORIGIN`: public URL, used for password reset links, forward-auth redirects, the OIDC issuer, and passkey origin/RP validation
- `AUTHERE_ALLOWED_ORIGINS`: comma-separated CORS allowlist for browser API clients
- `AUTHERE_TRUSTED_PROXIES`: comma-separated IP addresses of the reverse proxies allowed to supply client IPs for rate limiting and audit logs
- `AUTHERE_SWAGGER_ENABLED`: set to anything to expose `/docs` in release builds

`AUTHERE_ALLOWED_ORIGINS` grants access to the authenticated Authere API. Only list
browser front ends you trust with account administration; a protected application's
origin does not need to be added for normal forward auth or server-side OIDC.

### Password reset links

In **Admin → Users**, select **Password** beside the user, then **Generate reset link**.
Copy the link before closing the dialog and share it privately with the user.
Authere does not send email. Set `AUTHERE_ORIGIN` to the public HTTPS origin so
recipients can open the link.

The link expires after 30 minutes. Generating another link or changing the
password invalidates it. Opening the link leaves it usable until the user
successfully sets a password. That signs them out of all Authere sessions.
They then sign in normally, including TOTP if enabled. Passkeys and app
passwords stay in place.

### Sessions

Session expiry is an absolute deadline measured from password/MFA or passkey sign-in. Refreshing
credentials, visiting another protected app, and issuing OIDC tokens do not extend it.
Access tokens expire after at most 15 minutes and never outlive the session. Changing
the setting affects new logins; existing sessions keep their original deadline.
Role changes and account deactivation are checked on each authenticated request.
Logout and password changes revoke Authere, forward-auth, and provider-side OIDC sessions.
An OIDC application may also keep its own local session; configure its logout and
session lifetime separately.

### Passkeys

Open **Credentials → Add passkey** while signed in, name the passkey, and follow
your browser's prompt. Authere supports device passkeys, synced password managers,
and security keys that support discoverable credentials and user verification.
The login page recommends **Sign in with a passkey**; no username or password is needed.
Fingerprint, face, or PIN verification is required by the server, so passkey sign-in
already satisfies MFA and never asks for TOTP. Password sign-in still requires TOTP
or a recovery code when enabled.

Set `AUTHERE_ORIGIN` to the exact public HTTPS origin, such as
`https://auth.example.com`. Passkeys are bound to that hostname; changing it requires
enrolling new passkeys. HTTP is supported only at `http://localhost` for development;
use a domain rather than an IP address. The UI and passkey API must share this origin.
Use HTTPS when testing on other devices.

The browser integration uses standard WebAuthn with portable binary serialization
for Chrome/Edge, Firefox, and Safari, including mobile browsers. It does not require
conditional autofill, Level 3 JSON helpers, or a built-in authenticator. The browser
can offer another device or a security key. Unsupported browsers retain password
sign-in. Available passkey providers depend on the browser and operating system.

Each account can register up to 20 named passkeys. Removing a passkey signs out all
sessions, including sessions created with that credential. Keep another passkey or
your password and MFA recovery codes available. Authentication challenges expire
after five minutes and are consumed once; verification state stays in SQLite and
is bound to a host-only HttpOnly browser cookie. Stored credentials contain public
keys, not private keys. Creation, removal, and passkey sign-ins appear in the audit log.

Passkey checks: `cargo test --test passkey_flow` in `server/`, and
`npm run test:e2e -- passkeys.spec.ts` in `ui/` after
`npx playwright install chromium firefox webkit`. Chromium exercises a real virtual
CTAP2 authenticator end to end. Firefox and WebKit exercise browser integration,
portable serialization, cancellation, and fallback with simulated OS responses;
physical biometrics, security keys, and phone handoff require manual device testing.

### SSH public keys

In **Credentials → Add SSH key**, name the key and paste one line from your
OpenSSH `.pub` file. Each account can register up to 20 keys. Authere accepts
Ed25519, ECDSA, their OpenSSH security-key variants, and RSA (2048 bits or
larger). It discards comments and rejects key options. Compare the displayed
fingerprint with `ssh-keygen -lf ~/.ssh/id_ed25519.pub`. You can copy or remove
each key independently. Adding or removing a key creates an audit entry.

### SSH server authorization

Create one **SSH server** per host in **Admin → Applications**. Copy its token
when prompted. In **Config**, select an Authere user and enter the exact local
account name, for example `deploy`. OpenSSH requires an existing local account.
Mapping is manual by default. If you select required roles, the mapped user must
also have at least one of them.

Mappings use the immutable Authere user ID. Changing your Authere username
does not grant access to a matching local account. Several users can share a
local account with distinct keys. If the same key matches multiple active
users mapped to that account, Authere denies the offer.

#### Optional automatic mapping

In **Config → Automatic mapping**, choose the host type and save the policy.
Both Authere and the host must opt in. With an eligible key, the first approved
offer can create a mapping before SSH verifies the signature. Authere checks
the user's active status, key, current roles and the host's approval on every
offer. Turning the policy off pauses automatic grants. Manual grants still work.

First use requires an exact match to the original Authere username, starting
with an ASCII letter. Sensitive names such as `root` are excluded. Authere
reserves known names case-insensitively across renames and deletions. It also
remembers mapped accounts and users per server after removal. At upgrade,
Authere imports known names and removals from audit records and excludes
modified legacy profiles from automatic enrollment. Older history can be
incomplete, so hosts must protect their own existing names.

To restore a removed login or approve an existing folder, verify the owner,
then use **Config → Account mappings → Add mapping** with the exact login.
This grants access only to that user ID and keeps the name reserved.

**OpenSSH** requires a host-managed allowlist in `/etc/authere/ssh.json`.
Add an `auto_accounts` object, for example `{"alice":1001}`, to the existing
configuration. Check the Authere identity first and pin the exact local login
and numeric UID. Never pre-authorize unclaimed names, privileged or service
accounts. The helper checks the local account on every login, requires a
matching UID in 1000–60000 and excludes primary GID 0. Removing the entry
disables automatic access. Use manual mappings for shared accounts.

**SFTP** is for virtual accounts only. The trusted host adapter checks OS
and virtual accounts, reserved names and directory entries including case
variants and symlinks. It sends `auto_mapping` in the key offer as follows.

| Host check | Value | Effect |
| --- | --- | --- |
| OpenSSH allowlist and UID match | `ssh_allowlisted` | Use or create an OpenSSH mapping |
| Vacant virtual login and folder | `sftp_vacant` | Use or create an SFTP mapping |
| Occupied folder | `sftp_existing` | Use an existing mapping only |
| Protected login or failed check | Omit | Use manual mappings only |

The adapter must derive this field locally. Never forward a client's assertion.
Admin API clients can use `PUT /api/applications/{id}/ssh` with
`{"auto_mapping":"off"}`, `"ssh"` or `"sftp"` as the policy value.

#### OpenSSH setup

Install the [Python 3 helper](deploy/ssh_authorized_keys.py) on the SSH host.
These commands assume Debian and a dedicated service user named `authere-ssh`.

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin authere-ssh
sudo install -o root -g root -m 0755 deploy/ssh_authorized_keys.py /usr/local/bin/authere-ssh
sudo install -d -o root -g authere-ssh -m 0750 /etc/authere
sudoedit /etc/authere/ssh.json
sudo chown root:authere-ssh /etc/authere/ssh.json
sudo chmod 0640 /etc/authere/ssh.json
```

Put the HTTPS origin and this server’s token in `/etc/authere/ssh.json`.

```json
{"origin":"https://auth.example.com","token":"REPLACE_WITH_SERVER_TOKEN"}
```

Add these directives to [sshd_config](https://man.openbsd.org/sshd_config#AuthorizedKeysCommand).

```sshconfig
AuthorizedKeysCommand /usr/local/bin/authere-ssh %u %t %k
AuthorizedKeysCommandUser authere-ssh
```

Keep a recovery session open, validate with `sudo sshd -t`, reload sshd and
test a mapped account in a second session. OpenSSH checks local authorized
keys first. If Authere should be the sole public-key source for managed
accounts, set `AuthorizedKeysFile none` for those accounts after testing.
Other authentication methods and existing SSH sessions are unaffected.

The helper sends the account and offered public key over HTTPS. It prints
only that key on approval and no key on denial or service failure. OpenSSH
verifies the client's signature. Authere logs key decisions, which can
include probes before the client proves possession of the private key.
Use the SSH host logs to confirm successful logins.

#### Service API and revocation

`POST /api/ssh/authorize` requires `Authorization: Bearer <server-token>` and
a JSON body such as `{"username":"deploy","public_key":"ssh-ed25519 …"}`.
The token identifies the application. Here `username` is the case-sensitive
**local account**. A 200 response includes the owner's `user_id`, canonical
Authere `username` and current `roles`. Deny access on every other response.
Custom SSH services must verify the SSH signature themselves.

In **Config**, rotate a token to replace it immediately or revoke it to
disable that credential. Only a hash is stored. Update the host's configuration
after rotation. Disabling the application, removing a mapping or key, or
losing a required role takes effect on the next check. The former shared
`AUTHERE_SSH_AUTHORIZATION_TOKEN` is no longer accepted. Existing integrations
need a server token and a mapping policy.

#### Optional directory lookup

`GET /api/ssh/authorized-keys/{username}` remains a separate key export for
trusted directory clients. It **does not enforce SSH application policies**.
Leave `AUTHERE_SSH_LOOKUP_TOKEN` unset unless you need this export. Never give
this directory token to the authorization helper.

To enable export, set `AUTHERE_SSH_LOOKUP_TOKEN` to a dedicated random value
(e.g. `openssl rand -hex 32`) and restart Authere. Supply it as a bearer token
over HTTPS. It can read any active user's keys. Matching uses the
case-insensitive Authere username. Include `?user_id=<uuid>` to require a
specific identity because usernames can change. The response contains one
OpenSSH key per line and is empty for unknown, inactive, keyless or mismatched
users.

### Forward-auth security and upgrades

Register every protected HTTPS host in Applications. Unknown hosts, disabled apps,
and ambiguous policies are denied. Plain hostname patterns match literally; regex
patterns match the whole hostname. The longest matching path prefix takes precedence,
with a literal hostname preferred over a regex at the same path length. Equally
specific overlapping policies are denied, and disabling a specific policy does not
expose that path through a broader one. Encoded ambiguous paths are rejected.

Keep the Authere origin dedicated to Authere. Protected sites receive a separate
credential bound to their origin and application; it cannot authenticate to the
Authere API or another application. Sign-in handoffs expire after 60 seconds, can be
redeemed once, and require the browser state set on the protected origin.
Use separate HTTPS origins for applications with different trust levels: browser
same-origin rules do not isolate applications hosted under different paths.

For top-level HTTPS GET navigations, Authere can set the browser state on the
initial redirect. Proxies must pass through the full 303 response, including
`Set-Cookie` and `Location`, to use this shortcut. Keep `/.authere/start` available
for switching accounts and clients without navigation metadata. Authere rechecks
the current policy, account and roles on every authenticated request.

When upgrading from the older global-cookie flow, sign in again and regenerate the
Caddy configuration from the Applications UI. Proxy all `/.authere/*` routes to
Authere, including `/.authere/start`, and set this header on that proxy:

```caddyfile
header_up X-Authere-Target-Host {http.request.host}
```

Use a direct internal Authere upstream for forward-auth checks. Replace the generated
`AUTHERE_INTERNAL_HOST:3000` placeholder with that listener's internal address. Proxy hops must
preserve the original `X-Forwarded-Host`, `X-Forwarded-Proto`, and `X-Forwarded-Uri`;
missing or invalid metadata is denied. Keep Authere's listener and protected backends
reachable only through the intended reverse proxy. LDAP currently uses plaintext
simple bind and belongs on a private network or inside a TLS tunnel.

OIDC supports authorization code flow with S256 PKCE. `prompt=none` returns
`login_required` when no session exists. `max_age`, `prompt=login`, and `prompt=consent`
are rejected until their reauthentication/consent flows are implemented.

### Jellyfin

Tested with Jellyfin 12.4, LDAP-Auth 24 and
[Single Sign-On 0.1.0.8](https://github.com/lolerskatez/jellyfin-plugin-sso/releases/tag/v0.1.0.8).
Keep Jellyfin's API accessible to native clients. Leave LDAP-Auth enabled with
`uid` as the username, password login visible, and SSO-only mode off. Infuse
can keep its Jellyfin session or sign in with the Authere username and an
Authere app password. Keep a local recovery administrator.

1. Create a confidential OIDC application in Authere. Select **ES256 (P-256)**
   for its ID tokens. Other applications default to EdDSA. Register the exact
   callback `https://media.example.org/sso/callback/authere` and post-logout
   URL `https://media.example.org/web/index.html`, replacing the origin with
   the public Jellyfin origin.
2. Add a disabled provider named `authere` in Single Sign-On. Use the Authere
   origin as authority and issuer, the generated client ID and secret,
   `client_secret_post`, S256 PKCE, query response mode, `openid profile`
   and `preferred_username`. Use the public Jellyfin origin as the base URL.
   Disable automatic provisioning, role sync, admin provisioning and detailed
   error logging. Test discovery and check the callback URL before enabling it.
3. Match usernames once, checking aliases and resolving duplicates first.
   Prelink each Authere user UUID (the ID token's `sub`) to the retained
   Jellyfin user UUID. The importer trusts the supplied pairs, including
   aliases. Omit unconfirmed profiles. Supply a private JSON document on stdin
   containing a Jellyfin admin API key and the confirmed matches.

   ```json
   {"api_key":"REPLACE_ME","matches":[{"subject":"11111111-1111-4111-8111-111111111111","username":"example","user_id":"22222222-2222-4222-8222-222222222222"}]}
   ```

   ```sh
   python3 deploy/jellyfin_links.py --server http://127.0.0.1:8096 \
     --issuer https://auth.example.org < /run/private/jellyfin-links.json
   ```

   Review the dry run, then repeat with `--apply`. The plugin writes one
   link per request. If interrupted, check a new dry run and resume missing
   links. Keep the key and account list out of source control and logs.
4. Verify the dry run has zero pending links, then enable the provider.
   Check that browser sign-in and an existing device return the same Jellyfin
   user ID. Repeat the import for new LDAP users. Browser SSO logout can also
   sign the user out of Authere across devices. Jellyfin manages its own
   native client sessions.

### Dependency checks

Run `npm audit` in `ui/` and `cargo audit` in `server/` when updating dependencies.
Swagger UI uses a fixed vendored archive rather than downloading code during builds.
The lockfile still includes RSA through SQLx's disabled MySQL dependency, and the
Swagger build dependency uses a ZIP version with extraction advisories. RSA is not
compiled, and ZIP extraction processes the fixed vendored archive, not request data.
These are residual dependency warnings, not claims that the lockfile is advisory-free.

## Deploying

The expected production target is a Debian 13 LXC behind Caddy, with new binaries shipped by a webhook that fires on GitHub releases. Everything to set that up lives in `deploy/`:

```sh
# On a fresh LXC, as root:
scp deploy/* root@<lxc>:/opt/authere/
ssh root@<lxc> bash /opt/authere/bootstrap.sh
```

`bootstrap.sh` is idempotent. It installs runtime dependencies, generates the secrets, creates the `authere` user, installs the systemd units, and prints the remaining steps: first binary copy, `init-admin`, GitHub webhook config, and a Caddy snippet.

To skip the auto-deploy bit, drop a binary at `/opt/authere/authere_server` and start `authere.service`. The webhook service is optional.

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md). Short version: please don't, this is a personal project.

## License

Public domain. See [LICENSE](./LICENSE).
