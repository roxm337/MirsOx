# Accounts and access

Enroll the first owner, give each person a named account and turn off the shared tokens.

## Enroll the first owner

Run this from a trusted terminal on the server. It needs no token, and it works while shared tokens are off.

```sh
docker compose exec control control account enroll alice
```

Enter a password of at least 15 characters and at most 256 bytes at the prompt. The command prints a private authenticator key once. Add it to your authenticator using time-based SHA-1, six digits and 30 seconds. Then open the console and select **Account and authenticator**.

The owner is an operator on every configured site. Enrollment works only while no account exists, so nobody can repeat it to add a second owner. The password and the key never appear in command arguments or service logs.

If you add a site later, give the owner access to it with `account access`, described below.

## Add more accounts

```sh
docker compose exec control control account create bob shop:operator community:viewer
docker compose exec control control account list
```

Use a lowercase username beginning with a letter, with up to 48 letters, digits, underscores or hyphens. Each grant applies to one site.

- **Viewers** can read policies and redacted event data.
- **Operators** can also change the site, and read its bans and audit log. Their account name is recorded with each change.
- **Every site** is required for deployment metrics, resources and database status. An operator on every site can also read [account activity](#account-activity).
- The IP lists are shared. Everyone can read them, and an operator on every site can [decide about a change](ip-intelligence.md#review-an-abnormal-change).

The following commands replace all grants or remove an account. Both end its sessions at once.

```sh
docker compose exec control control account access bob shop:viewer
docker compose exec control control account remove bob
```

## Sign-in rules

Keep device clocks synchronized. Only the current [TOTP](https://www.rfc-editor.org/rfc/rfc6238) step is accepted, once per account. Five failed attempts within the account's one-minute window block sign-in until that window ends.

The console keeps its bearer credential in page memory. Named sessions expire after one hour. **Sign out** revokes the session on the server. Closing or refreshing the page loses the local credential but leaves the session valid until expiry. PostgreSQL stores Argon2id password hashes, session digests and retrievable authenticator keys. Protect the database and backups accordingly.

Sign-ins, sign-outs and session checks use their own database connections. Slow traffic queries do not delay them.

## Recover a lost password or authenticator

Remove the account and create it again with the same grants. It gets a new password and a new key. The old password, key and sessions stop working.

```sh
docker compose exec control control account remove bob
docker compose exec control control account create bob shop:operator
```

If the owner was the only account, run `account enroll` again after removing it. Recovery needs access to the Docker host, and the access log records each step.

## Account activity

**Audit log → Account activity** shows sign-ins, failed sign-ins, sign-outs, and accounts that were enrolled, created, changed, removed or created again. Entries are kept for 90 days. Only operators on every site and the shared operator token can read them. Each site's own audit log contains no account activity.

Failed sign-ins share one entry per account, reason and hour, with a count and the time of the latest attempt. The reason separates a wrong password from **Correct password, wrong code**, which can mean that someone knows the password. A name that matches no account is counted but never stored, because people sometimes type a password into the name field.

The log does not record source addresses, because the service sees only Docker's network. It also does not record the use of shared tokens, which belong to nobody. Sign-ins that cannot succeed are refused without an entry. Examples are a name with capital letters, a code that is not six digits, and attempts turned away with a 429 because two password checks were already running.

## Turn off shared tokens

**The demo profile has shared tokens enabled.** The [production profile](production.md) has none, so skip this section there. The tokens give installation-wide access without a second factor. Turn them off in this order.

1. Enroll the owner and sign in to the console once.
2. Move Prometheus to the [metrics credential](operations.md#prometheus), and move other API clients to named accounts.
3. Set `WAF_SHARED_TOKENS=0` in the project's `.env` and recreate the control service.

```sh
docker compose up -d --no-deps --force-recreate control
```

The service no longer reads the token files after that. To delete the tokens as well, remove both files and run `./demo/init.sh`, which leaves empty files in their place because Compose needs them to exist.

```sh
rm -f .runtime/admin_token .runtime/viewer_token
./demo/init.sh
```

To restore shared access, set `WAF_SHARED_TOKENS=1`, run `./demo/init.sh` to create any missing tokens and recreate the control service.

## Reach the console from another computer

The console listens on the server's loopback address and accepts only the names `127.0.0.1` and `localhost`. An SSH tunnel works without any change. Open <http://127.0.0.1:18090/> while it runs.

```sh
ssh -L 18090:127.0.0.1:18090 user@server
```

To use a private HTTPS name instead, set `WAF_CONSOLE_HOSTS` in `.env` and recreate the control service. Separate several names with commas. Use lowercase names without a scheme, port or wildcard. The service refuses to start if a name is invalid.

```sh
WAF_CONSOLE_HOSTS=waf.example.internal
```

Then run a TLS proxy on the same server, reachable only from your private network or VPN. It must keep the original `Host` header. For nginx, turn off buffering so that the live view keeps updating.

```nginx
server {
    listen 10.0.0.5:443 ssl;
    server_name waf.example.internal;
    ssl_certificate     /etc/ssl/waf.example.internal.crt;
    ssl_certificate_key /etc/ssl/private/waf.example.internal.key;

    location / {
        proxy_pass http://127.0.0.1:18090;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_buffering off;
    }
}
```

Requests for any other name get a 400. This stops a hostile web page from pointing its own domain at the console. The API sends no cross-origin permission, so other sites cannot read it from a visitor's browser. Do not publish the console on the internet.

## API access

POST JSON containing `name`, `password` and `code` to `/v1/login`. Send the returned `token` as a bearer credential. GET `/v1/session` returns the account and grants. DELETE the same endpoint to sign out. See the [management API](api.md).

## Shared tokens

`./demo/init.sh` creates two tokens. `.runtime/admin_token` gives operator access and `.runtime/viewer_token` gives read-only access. On macOS, `pbcopy < .runtime/admin_token` copies the token without printing it. Keep the console on loopback, because the demo serves it over HTTP.

Both tokens work across all sites, and actions taken with them have no individual attribution. The viewer token can read site policies, including custom ranges, and investigation notes. It cannot modify state or retrieve the ban list, audit log, account activity or exact client addresses in event records. Keep sensitive information out of notes.

To check this behavior on disposable volumes, run both suites.

```sh
uv run --frozen python demo/verify_accounts.py
uv run --frozen python demo/verify_access.py
```
