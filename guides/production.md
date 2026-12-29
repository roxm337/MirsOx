# Install on a server

Protect your first application on a Linux server, keep its certificate up to date and undo a change that goes wrong.

MirsOx has not had an independent security audit yet. Try it with a copy of your application first.

## Before you start

- A Linux server with Docker Engine, Docker Compose 2.24.4 or newer, Python 3.9 or newer and OpenSSL
- A public name for the application, such as `shop.example.com`
- Ports 80 and 443 free on the server. Docker opens published ports past host firewalls such as `ufw`, so check the rules at your hosting provider too.
- The address of the application. Visitors must not be able to reach it directly later.

Download MirsOx and build it. Use the latest [release](https://github.com/roxm337/MirsOx/releases) in place of the version.

```sh
git clone --branch v0.2.0 https://github.com/roxm337/MirsOx.git
cd MirsOx
docker compose build agent
```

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

`up` shows what the change does to stored policies before anything stops. Visitors were offline for about four seconds in a local test, while the services restarted. If the new configuration does not work, `up` returns to the former one by itself and leaves your files in `config` with the ending `.refused`.

**To undo a change,** run this. If your latest edit does not run, because `up` was interrupted or you have not run it yet, this drops the edit and starts the configuration that worked. Otherwise it returns to the configuration before that, and a second run undoes the undo.

```sh
./mirsox rollback
```

If routes were renamed or removed in between, the current policy may not fit the earlier file. A route that returns gets the last limit that it had. If the current policy has rules for a route that is gone, MirsOx publishes the last earlier policy that fits, and policy changes that you made since are not in it. Either way this is a new revision, and the command and the audit log say what happened.

A rollback covers `config/` and `.env`. It does not return to an older version of MirsOx. For that, [restore a backup](#back-up-and-restore) that you made with the older version.

## Update MirsOx

Read the [changelog](../CHANGELOG.md) first. Make a backup, because newer policies may not work with an older version.

```sh
./mirsox backup
git fetch --tags && git checkout v0.2.1
docker compose build agent
./mirsox up
```

## Back up and restore

```sh
./mirsox backup /srv/backups/mirsox-2027-01-01
```

Copy the folder to another host, together with `.env`, `config/` and the keys in `.runtime`. A backup is useless without them. To restore, put those files back in a copy of the same MirsOx version and run the following. The database must be empty. On the same server, `docker compose down --volumes` empties it. **That deletes all present data for good,** so check the backup first.

```sh
docker compose build agent
./mirsox restore /srv/backups/mirsox-2027-01-01
./mirsox up
```

[Backup and disaster recovery](operations.md#backup-and-disaster-recovery) lists what a backup leaves out.

## Move from the demo profile

If you already protect an application with the edited demo files, keep your accounts, policies, bans and events. Create your own [named account](accounts.md#enroll-the-first-owner) first, because the shared tokens stop working.

```sh
./mirsox init --adopt
./mirsox check
./mirsox up
```

`init --adopt` copies `demo/sites.toml` to `config/sites.toml` and `compose.override.yaml` to `config/compose.yaml`. Your certificates in `.runtime/certs` stay in place. `up` removes the sample containers. The gateway now listens on ports 80 and 443 of every address, and not only on this server.

**To go back,** remove the lines `COMPOSE_FILE` and `WAF_SHARED_TOKENS` from `.env`, run `./demo/init.sh` and start the former profile with `docker compose up -d --no-build --force-recreate --wait`.

## Limit where the gateway listens

Set these in `.env` and run `./mirsox up`. An address in front of the port limits it to that address. The redirect always leads to port 443, so keep that port for visitors.

```sh
WAF_LISTEN_HTTPS=192.0.2.10:443
WAF_LISTEN_HTTP=192.0.2.10:80
```

If a load balancer or CDN stands in front of MirsOx, also set up the [client address](sites.md#client-ip-behind-a-proxy). Otherwise every visitor shares one limit.
