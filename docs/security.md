# Security notes

## What certrelay holds

| Secret | Where | Power |
|---|---|---|
| DNS token (Gandi PAT) | `token_file`, mounted read-only | Rewrites the zone's records, so it can obtain any certificate for it. **The most powerful thing here.** Give it the narrowest scope Gandi allows (LiveDNS records of the zone), and an expiry. |
| ACME account key | `state/account/key.pem` (0600) | Orders and revokes certificates for this account. |
| Certificate keys | `state/certs/*/key.pem` (0600), 3 archived versions | Impersonating the names they cover until they expire. |
| SSH key | `private_key_file`, mounted read-only | Running `certrelay receive` on the targets, nothing else (see below). |
| OIDC client secret | `client_secret_file` | Signing users in through the identity provider. |
| Session key | `state/session.key` (0600) | Forging UI sessions: deleting it signs everybody out. |
| Local accounts | `state/users.json` (0600; refused if readable by others) | bcrypt hashes (cost 12) of the passwords, the TOTP secrets in clear (next to the certificate keys of the same directory, a key to encrypt them there would protect nothing), the security keys' public keys, SHA-256 of the recovery codes. |

Back up `state/` with the same care as the keys it holds.

## The target side

```
# /var/lib/certrelay/.ssh/authorized_keys
command="sudo -n /usr/local/bin/certrelay receive",restrict,from="10.0.0.5" ssh-ed25519 AAAA... certrelay

# /etc/sudoers.d/certrelay
certrelay ALL=(root) NOPASSWD: /usr/local/bin/certrelay receive
```

- `command=` ignores whatever the client asks to run.
- `restrict` disables port, agent and X11 forwarding and the PTY.
- `from=` refuses the key from any other address.
- sudo matches the arguments exactly: `certrelay receive -config /tmp/x` is
  refused, so the receiver always reads `/etc/certrelay/receiver.yaml`.

The receiver refuses a configuration file that is writable by group or
others, or that belongs to anyone but root. Whoever can edit it decides what
root writes.

For each request it checks, in this order, before touching a file:

1. that the protocol version is known and the request is under 1 MiB;
2. that the certificate name is configured on this host;
3. that the key matches the leaf;
4. that every `require_names` entry is in the SAN;
5. that the leaf is valid now and for at least `min_validity` (7 days by default);
6. that the chain verifies against the system roots, plus `roots_file` if set,
   for TLS server use.

A compromised certrelay can therefore push only a publicly trusted
certificate for the names a target already accepts. That is the same power
the DNS token gives it anyway. It cannot write other paths, change owners or
modes, or run another command.

## The web UI

- **Local accounts** (`auth.local`): a password (12 to 72 bytes, bcrypt), then
  a second factor, required unless `mfa: optional`:
  - an authenticator app: RFC 6238 (SHA-1, 6 digits, 30 s, one step of
    skew), each code accepted once;
  - a security key: WebAuthn (go-webauthn), as a second factor with an
    allow-list, for the host name of `public_url` only;
  - ten recovery codes (60 bits each), each good once.
  An unknown user costs as much as a wrong password and gets the same answer.
  After the password, the pending sign-in lives in memory for 5 minutes, its
  token in a SameSite=Strict cookie, and dies after 5 wrong factors. A
  temporary password (from `user add` / `user reset`) or a missing second
  factor gives a session that reaches only the account page until it is
  dealt with. Each change to a sign-in asks the current password. A password
  change or a reset raises the account's epoch: its other sessions end.
- **Brute force**: every try is counted before it is checked, so parallel
  requests are counted one by one.
  - Per client address (an IPv6 client by its /64): 5 free failures
    (passwords, codes, security keys, current passwords), then a lockout
    doubling from 1 s up to 15 minutes (`429` with `Retry-After`). certrelay
    is meant to be reached directly: behind a reverse proxy every client
    would share the proxy's address.
  - Per pending sign-in: 5 second factors at most.
  - Per account (`users.json`): after 5 wrong second factors in a row, the
    account's second factor locks for 1 minute, doubling up to an hour.
    Those need the password, so nobody can lock someone else out without it.
  - A security key whose signature counter goes backwards (a clone) is refused.
- Signed tokens (session, flash, OIDC state, TOTP set-up) carry their purpose
  in the MAC: one cannot pass for another. A TOTP set-up is also bound to the
  session and the account's epoch. A new account starts at a random epoch, so
  a deleted account's cookies never fit a new account of the same name.
- With OIDC, only the users or groups in `allowed_users` / `allowed_groups`
  get a session, after a PKCE code flow with state and nonce checks. The
  provider's own second factor is trusted.
- Everyone signed in can do everything, user management included: certrelay
  has one role.
- With no sign-in configured, certrelay refuses to listen on anything but
  loopback. Reach it through `ssh -L`.
- Sessions are HMAC-signed cookies (HttpOnly, SameSite=Lax, Secure over TLS),
  12 hours by default. Signing out drops the cookie; to end a session stolen
  with it, change the password (or reset the account).
- Every POST needs the session's CSRF token (a header for the security keys'
  JSON calls), and a cross-site `Origin` or `Sec-Fetch-Site` is refused.
- `Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'`.
  The second-factor and account pages also allow `script-src 'self'` and
  `connect-src 'self'` for `static/webauthn.js`, the only script; no inline
  script anywhere.
- Ordering a certificate from the UI needs an explicit tick, because the CA's
  rate limits count.
- `/metrics` and `/healthz` need no sign-in. They expose names, serials and
  dates, never a key.

## Deliberately left out

- **Editing secrets in the UI.** They stay in files that the UI cannot read
  back.
- **Running arbitrary deploy commands from the server.** The receiver's
  configuration owns the reload command, by design.
- **Trust on first use for host keys.** A scan proposes a key; a human
  compares the fingerprint and pins it.
- **Multi-user roles.** Everyone allowed in is an administrator. Keep the
  allow-list short.
