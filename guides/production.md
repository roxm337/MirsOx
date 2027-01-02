# Install on a server

Protect your first application on a Linux server, keep its certificate up to date and undo a change that goes wrong.

MirsOx has not had an independent security audit yet. Try it with a copy of your application first.

## Before you start

- A Linux server with Docker Engine, Docker Compose 2.24.4 or newer, Python 3.9 or newer and OpenSSL
- A public name for the application, such as `shop.example.com`
- Ports 80 and 443 free on the server. Docker opens published ports past host firewalls such as `ufw`, so check the rules at your hosting provider too.
- The address of the application. Visitors must not be able to reach it directly later.

Download the latest [release](https://github.com/roxm337/MirsOx/releases), check its signature and unpack it. Use the current version in place of `0.2.1`. You need no GitHub account.

```sh
VERSION=0.2.1
SOURCE=https://github.com/roxm337/MirsOx
FILE=mirsox-$VERSION.tar.gz
curl -fLO $SOURCE/releases/download/v$VERSION/$FILE
curl -fLO $SOURCE/releases/download/v$VERSION/$FILE.sigstore.json

COSIGN=ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d
docker run --rm --user 0 -v "$PWD:/w:ro" $COSIGN \
  verify-blob-attestation --type slsaprovenance1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity $SOURCE/.github/workflows/release.yml@refs/tags/v$VERSION \
  --bundle /w/$FILE.sigstore.json /w/$FILE

tar -xzf $FILE
mv mirsox-$VERSION mirsox && cd mirsox
```

Continue only if the check prints `Verified OK`. It proves that GitHub built this archive from the MirsOx repository at that version and that nobody changed it since. The archive names every image by its exact content, so the images are covered too. It does not prove that the code has no flaws.

## Install the first site

**1. Describe the site.** The command asks for what you leave out. In a script it never waits for an answer and stops with an error instead.

```sh
./mirsox init --site shop --host shop.example.com \
  --origin https://10.0.0.5:8443 --origin-name shop.example.com
```

| Your application | Add |
| --- | --- |
| Uses HTTPS and you give its address, or its certificate has another name | `--origin-name` with the name in that certificate. The gateway refuses any other server. |
| Uses a certificate from your own authority | `--origin-ca ca.pem` |
| Runs in a container on this server | `--origin http://CONTAINER:PORT` and `--network NAME` with the Docker network of that container. Compose usually calls it `<project>_default`. |

This writes your settings to `config/` and `.env` and creates the secrets in `.runtime/`. An update of MirsOx never touches `config/`. Keep `.runtime` private and back it up.

Use a directory that only trusted administrators can modify. Keep `.runtime` at mode `0700` and `.env` at `0600`. Some files inside `.runtime` must remain readable by individual containers. Avoid recursive permission changes. Use real directories and files for `.runtime`, its immediate entries, `.env` and `config`. Before migrating with `init --from`, replace symbolic links inside the runtime and configuration trees with the intended files.

**2. Install a certificate.** With [certbot](https://certbot.org), get the first one while port 80 is still free. The command needs the public name to lead to this server.

```sh
sudo certbot certonly --standalone -d shop.example.com
sudo ./mirsox certificate shop \
  --cert /etc/letsencrypt/live/shop.example.com/fullchain.pem \
  --key /etc/letsencrypt/live/shop.example.com/privkey.pem
```

Any other certificate works the same way. The file needs the certificate first and then its chain. The command refuses a certificate that browsers or nginx would refuse, such as one for another name, one that ends within a day or one that does not match its key.

**3. Check everything.** This changes nothing. It sends one request to each application from the networks that the gateway will use.

```sh
./mirsox check
```

**4. Start.**

```sh
./mirsox up
```

The command waits until every service is healthy and then sends a request to each site through the gateway.

**5. Create your account.** Shared tokens are off in this profile. See [accounts and access](accounts.md) for more users and for reaching the console from your own computer.

```sh
docker compose exec control control account enroll alice
```

**6. Send visitors to MirsOx.** Test the site before you change DNS. Use the address of this server.

```sh
curl --resolve shop.example.com:443:192.0.2.10 https://shop.example.com/
```

Then change DNS, watch **Traffic explorer** for refused visitors and [correct false blocks](policies.md#correct-a-false-block). CRS blocks from the first request, while bot and network filters only observe until you change them. Finally, close direct access to the application, or attackers can go around MirsOx.

## Renew certificates

The gateway serves the challenge files of a certificate tool on port 80 and sends every other request there to HTTPS. No request on port 80 reaches an application. Let certbot use this from now on, and hand each new certificate to MirsOx.

```sh
sudo certbot reconfigure --cert-name shop.example.com \
  --webroot -w "$PWD/.runtime/acme" \
  --deploy-hook "$PWD/mirsox certificate --certbot"
```

`reconfigure` needs certbot 2.3.0 or newer and tests the renewal before it saves this. With an older version, such as in Debian 12, run `certbot certonly --force-renewal -d shop.example.com` with the last two options instead. After each renewal, MirsOx checks the new certificate, loads it without interrupting visitors and confirms that they get it. If that fails, the former certificate stays. One certificate can cover several sites.

**System health** shows when each certificate ends. From 14 days before, the console, the control service log and the [alert webhook](console.md#live-traffic-reports-and-notifications) carry a [warning](operations.md#warnings).

## Change something

Edit `config/sites.toml` to add sites, routes or limits. [Configure sites](sites.md) explains each setting. Put your own Compose settings in `config/compose.yaml`. Then run the same two commands.

The production CLI checks the merged Compose settings. Only the gateway can publish its HTTP and HTTPS listeners publicly. Keep the console on `127.0.0.1` or `::1` and use [private access](accounts.md#reach-the-console-from-another-computer) for remote administration. Leave the database and both Redis services unpublished. Keep named accounts and the ModSecurity rule engine enabled.

For the services of MirsOx, it also refuses settings that weaken their isolation: added or restored Linux capabilities, a removed or `unconfined` security option, the process or IPC namespace of the host, devices, and mounts of the Docker socket or of system folders such as `/run`. Your own containers can use these settings, but a container on a network of the database or Redis must not publish ports beyond this server.

`./mirsox rollback` and the automatic return to a former configuration only print a notice about such settings, because they ran before. Loose file permissions also only print a notice in `./mirsox certificate` and `./mirsox rollback`, so a renewal never fails for that reason.

An application that refuses connections does not stop `./mirsox rollback`. The command reports what visitors get until the application works again. If you stopped its container, start it first: the gateway needs its name to start, unless you set [`resolve = true`](sites.md#origins). `./mirsox check` and `./mirsox up` still refuse a configuration whose application does not answer.

The agent, collector and control service run with numeric non-root users, read-only root filesystems, no Linux capabilities and privilege escalation disabled. Bootstrap runs as root to prepare volume ownership. Keep local overrides under administrator control. Running Compose directly bypasses the CLI checks.

```sh
./mirsox check
./mirsox up
```

**To add a site,** describe it in `config/sites.toml` first and lead its name to this server. Then get its certificate while MirsOx runs, and start.

```sh
sudo certbot certonly --webroot -w "$PWD/.runtime/acme" -d blog.example.com \
  --deploy-hook "$PWD/mirsox certificate --certbot"
./mirsox up
```

`up` shows what the change does to stored policies before anything stops. Visitors were offline for about four seconds in a local test, while the services restarted. If the new configuration does not work, `up` returns to the former one by itself and leaves your files in `config` with the ending `.refused`. That includes files of MirsOx that you changed, such as `gateway/forward.inc`.

**To undo a change,** run this. If your latest edit does not run, because `up` was interrupted or you have not run it yet, this drops the edit and starts the configuration that worked. Otherwise it returns to the configuration before that, and a second run undoes the undo.

```sh
./mirsox rollback
```

If routes were renamed or removed in between, the current policy may not fit the earlier file. A route that returns gets the last limit that it had. If the current policy has rules for a route that is gone, MirsOx publishes the last earlier policy that fits, and policy changes that you made since are not in it. Either way this is a new revision, and the command and the audit log say what happened.

A rollback covers `config/`, `.env` and an update in between. To return to an older version of MirsOx, see [Update MirsOx](#update-mirsox).

## Update MirsOx

Read the [changelog](../CHANGELOG.md) of the new version first and make a backup. Then update. Your settings, accounts, policies and events stay.

Keep the supplied images for core services. Production checks reject image substitutions, changes to private store networks or data mounts, and extra grants of database or Redis credentials. The Redis containers receive their ACL files. Only the control service receives the Redis monitoring password in plaintext.

Downloaded updates require signature verification. The `--without-signature` option is available only with a local `--archive` that you have already verified separately.

```sh
./mirsox backup
./mirsox update 0.2.1
```

The command downloads the release, checks its signature as above and refuses anything that does not pass. It then replaces the files of MirsOx, downloads the images and restarts the services. If the new version does not work, it puts the former one back and starts it again.

If you changed files that belong to MirsOx, such as `gateway/forward.inc`, the command names them and stops. Keep a copy of your changes and add `--overwrite`. It never replaces a file of your own that happens to have the name of a new one, and asks you to move it.

**To return to the version before the last update,** also after you changed `config/` in the meantime, run this. It brings back the settings of that time as well.

```sh
./mirsox rollback --release
```

An older version may not know a kind of policy that a newer one introduced. The command then publishes the last earlier policy that it knows, and says so.

**If the server cannot reach GitHub's website,** download both files of the release on another computer and copy them to the server.

```sh
./mirsox update 0.2.1 --archive mirsox-0.2.1.tar.gz \
  --signature mirsox-0.2.1.tar.gz.sigstore.json
```

The server still needs the registries of the images that `release.json` lists, and the public Sigstore service for the signature. If only Sigstore is out of reach, check the signature on the other computer as shown in [Before you start](#before-you-start) and use `--without-signature` in place of `--signature`. An installation without any internet access is not supported yet.

## Back up and restore

For encrypted backups, install GnuPG 2.2.7 or newer. Generate a random key once in a private directory outside the installation and back it up separately. Losing it makes every backup encrypted with it unreadable.

```sh
mkdir -m 700 "$HOME/mirsox-keys"
key="$HOME/mirsox-keys/backup.key"
(umask 077 && set -C && openssl rand -hex 32 > "$key")
```

Keep this key at mode 0600. Choose a new destination for every backup. Allow space for a temporary plaintext copy under `.runtime` during backup, verification and restore. The copy is removed when the command ends, also after Ctrl-C or a lost SSH connection. A power failure or `kill -9` can leave it in a `.runtime/tmp*` directory, so use an encrypted host filesystem and delete such a directory once no backup or restore is running.

```sh
./mirsox backup /srv/backups/mirsox-2027-01-01 --key-file "$key"
./mirsox verify-backup /srv/backups/mirsox-2027-01-01 --key-file "$key"
```

Without `--key-file`, backups remain plaintext for compatibility. Use the same option for all three commands. Verification checks file integrity and matches the site configuration and deployment keys without starting Docker. Test a full restore periodically on a separate host to check database recovery.

Copy the backup off the server. Protect separate copies of `.env`, `config/` and the installation keys in `.runtime`, which the backup command leaves out. A backup is useless without them. Only restore backups from a trusted source.

To restore, put those files back in a copy of the same MirsOx version and run the following. The database must be empty. On the same server, `docker compose down --volumes` empties it. **That deletes all present data for good,** so run `verify-backup` first and keep a second copy of the backup elsewhere.

```sh
./mirsox restore /srv/backups/mirsox-2027-01-01 --key-file "$key"
./mirsox up
```

[Backup and disaster recovery](operations.md#backup-and-disaster-recovery) lists what a backup leaves out.

## Move from the demo profile

If you already protect an application with the edited demo files, keep your accounts, policies, bans and events. The shared tokens stop working, so you need a [named account](accounts.md#enroll-the-first-owner). An account that you have already keeps working. If you have none, create it after the move. Version 0.1.2 does not know the command `account enroll` yet.

Unpack a release next to the folder that you use now, and name that folder.

```sh
cd mirsox
./mirsox init --from /path/to/the/former/folder
./mirsox check
./mirsox up
```

`init --from` copies the secrets, certificates and settings from the other folder and leaves that folder as it is. Your `demo/sites.toml` becomes `config/sites.toml`, and `compose.override.yaml` becomes `config/compose.yaml`. If you stay in the same git copy, use `init --adopt` instead. If a mistake in an option stops the command, correct it and run the same command again. `up` removes the sample containers. The gateway now listens on ports 80 and 443 of every address, and not only on this server.

**To go back,** return to the former folder and run `docker compose up -d --no-build --force-recreate --wait`. In the same git copy, first remove the lines `COMPOSE_FILE` and `WAF_SHARED_TOKENS` from `.env` and run `./demo/init.sh`.

`init --from` can also bring a production installation to another folder. Certbot then still renews for the former folder, so run the command under [Renew certificates](#renew-certificates) again for each certificate.

## Build it yourself

Developers can use a copy from git instead of a release. Run `docker compose build agent` before `./mirsox check`, and update with git. `./mirsox update` works only with releases.

## Limit where the gateway listens

Set these in `.env` and run `./mirsox up`. An address in front of the port limits it to that address. The redirect always leads to port 443, so keep that port for visitors.

```sh
WAF_LISTEN_HTTPS=192.0.2.10:443
WAF_LISTEN_HTTP=192.0.2.10:80
```

If a load balancer or CDN stands in front of MirsOx, also set up the [client address](sites.md#client-ip-behind-a-proxy). Otherwise every visitor shares one limit.
