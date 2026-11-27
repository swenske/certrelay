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

- With OIDC, only the users or groups in `allowed_users` / `allowed_groups`
  get a session, after a PKCE code flow with state and nonce checks.
- Without OIDC, certrelay refuses to listen on anything but loopback. Reach
  it through `ssh -L`.
- Sessions are HMAC-signed cookies (HttpOnly, SameSite=Lax, Secure over TLS),
  12 hours by default.
- Every POST needs the session's CSRF token, and a cross-site `Origin` or
  `Sec-Fetch-Site` is refused.
- `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'`.
  The UI has no JavaScript at all.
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
