# Portcullis

A reverse proxy and port forward manager for Unraid, with the security built in.

It sits between your router and your apps. Every website visit and every raw port connection goes through the same checks before anything reaches an app, and everything is managed from one page on your home network.

- **Geofilter.** Allow only the countries you choose, or block the ones you don't, for everything or for one site or port.
- **HTTPS.** Free certificates from Let's Encrypt, renewed for you. Wildcard names work through six DNS providers.
- **Automatic bans.** Shuts out addresses that guess passwords or look for weaknesses. Works with Jellyfin's own sign-in page.
- **Blocklists.** Public lists of known attackers, refreshed twice a day.
- **Attack filter.** The OWASP Core Rule Set, starting in log-only mode.
- **Limits.** Requests and connections per visitor, so one address can't use everything up.
- **Access lists and private paths.** Keep an app, or part of one, to your home network.
- **Port forwards.** TCP and UDP for game servers and the like, with the same geofilter and bans.
- **Alerts.** Discord, ntfy, Gotify, Telegram or a webhook.
- **A log** of every connection, with country and network, and a history of every change.

## Install on Unraid

You need a domain name that points to your home's public address.

### 1. Let Unraid download the image

GitHub builds the image each time `main` changes and stores it as `ghcr.io/blujay8teen/portcullis`. Because this repository is private, the image is too. Choose one:

- **Make only the image public.** On GitHub, open the package, then Package settings, Change visibility. The code stays private. The image contains no secrets.
- **Sign Unraid in.** Create a GitHub token (classic) with only the `read:packages` permission. In the Unraid terminal, run `docker login ghcr.io -u blujay8teen` and paste the token as the password. Unraid keeps this in memory, so add it to your `go` file or repeat it after a restart.

### 2. Add the container

1. Copy [`unraid/portcullis.xml`](unraid/portcullis.xml) to `/boot/config/plugins/dockerMan/templates-user/my-Portcullis.xml` on your server.
2. In Unraid, open **Docker**, **Add Container**, and choose **Portcullis** from the template list.
3. If you reach your apps by container name, set **Network Type** to your custom Docker network. Otherwise leave it on **bridge** and use your server's IP address.
4. Select **Apply**.

### 3. Create your account

1. Click the Portcullis icon, then **Logs**, and copy the setup code.
2. Click the icon again, then **WebUI**. Your browser warns about the certificate, because it is one the container made for itself. Continue anyway.
3. Enter the code and choose a password. Then turn on two-factor sign-in under **Settings, Account**.

### 4. Forward the ports on your router

| From the internet | To your Unraid server |
| --- | --- |
| TCP 80 | 2080 |
| TCP 443 | 2443 |

Never forward the admin port (2181). It refuses visitors from outside your network, but there is no reason to expose it.

### 5. Add a site and check it

1. On **Certificates**, turn on **Test mode** while you get the ports working.
2. Under **Proxy hosts**, add your app and use **Test connection**.
3. When the certificate arrives, turn test mode off.
4. On your phone, turn Wi-Fi off and open the site. Then open the **Log** and check that the visit shows your phone's address and the right country.

That last step matters. If it shows `172.17.0.1` or your router's address instead, see [Hidden addresses](#hidden-addresses).

Now set the geofilter. Something that already forwards ports 80 and 443, such as Nginx Proxy Manager or SWAG, can keep running until you change the router, because the port numbers don't clash.

## Jellyfin

Choose **Jellyfin** as the app when you add the host. This fills in the port, watches its sign-in page for guessed passwords and adds the one attack filter exception it needs.

Then, in Jellyfin, open **Dashboard, Networking** and add the Portcullis container's address under **Known proxies**. Without this, Jellyfin sees every visitor as a home device.

## Port forwards

To put a game server behind Portcullis:

1. Add the port under **Port forwards**.
2. In Unraid, edit the container and add a port mapping for the same number and protocol.
3. On your router, change the forward so that it goes to Portcullis instead of the game server.

The app sees Portcullis as the source of every connection. For TCP apps that support the PROXY protocol, you can pass on the real address.

If you forward many ports, give the container its own address on **br0**. Then no mappings are needed, and router forwards go to ports 8080 and 8443 on that address. Turn on **Host access to custom networks** in Unraid's Docker settings so that it can still reach apps on the server.

## Hidden addresses

A geofilter is only as good as the address it is given. Two things can hide a visitor's address:

- **Docker**, mostly when a visitor arrives over IPv6 and the container only has IPv4. Remove the AAAA record for your domain, or turn on IPv6 for the Docker network.
- **A router** that puts its own address on forwarded traffic. Look for a setting such as "masquerade", "source NAT" or "hide NAT" on the port forward. Until it is fixed, add the router's address under **Settings, Other addresses that hide visitors**. Otherwise strangers look like home devices and skip every filter.

Portcullis treats Docker's own address as a stranger, and the Overview warns you if either problem seems to be happening.

## What is checked, in order

1. **Bans and blocklists**, as soon as a connection opens.
2. **The site name.** Unknown names get no answer and no certificate, so scanners learn nothing.
3. **Access list, then geofilter**, before the certificate is shown.
4. **Request limit**, known attack paths and private paths.
5. **Attack filter**, on the address, headers and first 128 KB of the body.
6. The request goes to the app, with forged address headers removed.
7. **Failed sign-ins** are counted from the app's answer.

Devices on your home network skip bans, blocklists, the geofilter and request limits. Access lists apply to everyone. Let's Encrypt's checks are let past the geofilter, but only while a certificate is being requested.

## Limits to know about

- It can't stop an attack large enough to fill your internet connection.
- Country data is about right, not exact, and anyone can use a VPN in a country you allow. Treat the geofilter as a way to cut noise, not as a lock.
- Failed sign-ins are only seen in apps that answer them with 401 or 403. Jellyfin does. Apps such as Nextcloud and Home Assistant don't, but have protection of their own.
- The attack filter looks at requests only, and can be wrong. Keep it in log-only mode until the log looks clean.
- HTTP/3 isn't supported. Browsers use HTTP/2 instead.

## Looking after it

**Update:** select **Check for Updates** on Unraid's Docker page.

**Back up:** the database is copied into `backups` in the data folder every day, and 7 copies are kept. To back up everything, save the whole folder. Keep `secret.key` with it, because stored passwords and keys can't be read without it.

**Restore:** stop the container, delete `portcullis.db`, `portcullis.db-wal` and `portcullis.db-shm`, copy a backup into place as `portcullis.db`, and start the container.

**Locked out:** run this in the Unraid terminal, then use the new setup code in the log. Your sites and settings are kept.

```bash
docker exec Portcullis /portcullis reset-admin && docker restart Portcullis
```

## Options

Set these on the container. Everything else is on the admin page.

| Variable | Default | What it does |
| --- | --- | --- |
| `PUID`, `PGID` | `99`, `100` | The user that owns the data folder and runs the program |
| `ADMIN_ALLOW` | | Extra networks that may open the admin page, such as `100.64.0.0/10` for Tailscale |
| `ADMIN_TLS` | `on` | `off` serves the admin page over plain http |
| `HTTP_PORT`, `HTTPS_PORT`, `ADMIN_PORT` | `8080`, `8443`, `8181` | Ports inside the container; useful with host networking |
| `LOG_LEVEL` | `info` | `debug` for more detail in the container log |
| `ACME_CA`, `ACME_CA_ROOT` | | Use another certificate authority, and a file with its root certificate |

## Development

Go for the server, React for the interface, SQLite for storage, all in one program.

```bash
npm ci --prefix web && npm run build --prefix web    # build the interface
DATA_DIR=./data go run ./cmd/portcullis              # run it
go test ./...                                        # unit and integration tests
docker build -t portcullis:test . && sudo python3 test/e2e.py portcullis:test geo
```

The last line runs the real container the way Unraid does and connects to it from Australian and US addresses. `geo` is a folder with `country.mmdb` and `asn.mmdb` from [DB-IP](https://db-ip.com/db/lite.php).

| Folder | What is in it |
| --- | --- |
| `internal/engine` | Websites: accepting, checking and passing on requests |
| `internal/stream` | TCP and UDP port forwards |
| `internal/guard` | The address rules both of them share, and bans |
| `internal/netid` | Telling home, internet and hidden addresses apart |
| `internal/waf`, `geo`, `blocklist`, `certs` | One protection each |
| `internal/api`, `web` | The admin page and its API |

Location data by [DB-IP](https://db-ip.com), used under CC BY 4.0. Attack rules by the [OWASP CRS project](https://coreruleset.org).
