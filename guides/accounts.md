# Accounts and access

Create named users with an authenticator, give them a role for each site and turn off the shared tokens.

## Named accounts

Run the account commands from a trusted host terminal. The bootstrap service applies the additive database migration when you start the rebuilt stack.

```sh
docker compose exec control control account create alice shop:operator community:viewer
docker compose exec control control account list
```

Use a lowercase username beginning with a letter, with up to 48 letters, digits, underscores or hyphens. Enter a password of at least 15 characters and at most 256 bytes at the prompt. The CLI prints a private enrollment key once. Add it to your authenticator using time-based SHA-1, six digits and 30 seconds. Select **Account and authenticator** in the console. Keep device clocks synchronized. Only the current [TOTP](https://www.rfc-editor.org/rfc/rfc6238) step is accepted, once per account. Five failed attempts within the account's one-minute window block login until that window ends.

The console keeps its bearer credential in page memory. Named sessions expire after one hour. **Sign out** revokes the session on the server. Closing or refreshing the page loses the local credential but leaves the session valid until expiry. PostgreSQL stores Argon2id password hashes, session digests and retrievable authenticator keys. Protect the database and backups accordingly.

Each grant applies to one site. Viewers can read policies and redacted event data. Operators can also modify the site and read bans and audit records. Named writes include the account name in the audit log. The feed catalog is shared. Deployment metrics, resources and database status require access to every site.

The following commands replace all grants or remove an account. Both revoke its sessions. For password or authenticator recovery, remove and recreate the account with a fresh key.

```sh
docker compose exec control control account access alice shop:viewer
docker compose exec control control account remove alice
```

**Shared tokens remain enabled by default** and give installation-wide access without MFA. Verify a named operator login first. To require MFA, set `WAF_SHARED_TOKENS=0` in the project's `.env` and run `docker compose up -d --no-deps --force-recreate control`. This also disables existing token-based API clients and Prometheus scraping. Keep the secret files mounted. Restore `WAF_SHARED_TOKENS=1` and recreate control to re-enable shared access.

For API access, POST JSON containing `name`, `password` and `code` to `/v1/login`. Send the returned `token` as a bearer credential. GET `/v1/session` returns the account and grants. DELETE the same endpoint to sign out. Run `uv run --frozen python demo/verify_accounts.py` to check account behavior on disposable volumes.

## Shared tokens

`./demo/init.sh` creates two tokens. `.runtime/admin_token` gives operator access and `.runtime/viewer_token` gives read-only access. On macOS, `pbcopy < .runtime/admin_token` copies the token without printing it. Keep the console on loopback, because the demo serves it over HTTP.

Run `./demo/init.sh` when upgrading an existing installation to provision the additional `.runtime/viewer_token`. The viewer token works across all sites. It can read site policies, including custom ranges, and investigation notes. It cannot modify state or retrieve the ban list, audit log or exact client addresses in event records. Keep sensitive information out of notes. Both tokens grant installation-wide access and are shared credentials. Shared-token actions have no individual attribution.
