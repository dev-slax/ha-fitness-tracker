# Standalone: running without the Home Assistant Supervisor

The app is written for Home Assistant Operating System: the Supervisor checks the
login, forwards the request from `172.30.32.2`, and names the user in
`X-Remote-User-*` headers. Nothing else can reach it.

On a container install (Home Assistant Core in Docker on Unraid, Synology, a NAS)
there is no Supervisor and no ingress, so the app as shipped cannot be opened.
This folder runs the same binary behind a proxy that does the Supervisor's job.

## What the proxy must do

1. **Authenticate the person.** Here: basic auth. Any front end that ends with a
   `$user` works (Authelia, oauth2-proxy, Caddy `basicauth`).
2. **Replace the identity headers** — never forward what the browser sent.
   `proxy_set_header` does this in nginx: every request leaves with the headers
   this config sets, so a browser cannot name itself.
3. **Come from a known address.** The app only answers the one address in
   `FITNESS_ALLOWED_ADDR`; the proxy holds that address on the compose network.
4. **Send the shared secret** in `X-Ft-Proxy-Secret`. Without it anything else
   that can reach the app from that address space could claim any user.

## Run it

```bash
cd standalone
cp .env.example .env      # then fill it in
htpasswd -c -B nginx/htpasswd dave          # or: openssl passwd -apr1
docker compose up -d --build
```

Then open `http://<host>:8099`. `FT_PORT` changes the port.

`.env`:

| Name | What it is |
|---|---|
| `FT_PROXY_SECRET` | 32 random bytes. `openssl rand -hex 32`. Never commit it. |
| `FT_HA_URL` | `http://homeassistant:8123/api/` — reachable from the app container |
| `FT_HA_TOKEN` | a Home Assistant long-lived token, only to read sensor states |
| `FT_PORT` | host port for the proxy, default `8099` |

The token is the app's only way to read sensors. Create it for a user who can
read states and nothing else if you care to; Home Assistant long-lived tokens
are not scoped any finer than the user's own permissions.

## What it does not do

- **No sidebar panel.** The Home Assistant panel comes from ingress, which needs
  the Supervisor. Open the URL directly, or add a bookmark; `panel_iframe` with a
  basic-auth URL will prompt for credentials in every session and is not
  recommended.
- **No add-on backup integration.** `backup: cold` in `fitness_tracker/config.yaml`
  is a Supervisor feature. Back up the `ft-data` volume yourself; it holds the
  SQLite database and nothing else.
- **No automatic updates.** `docker compose pull && up -d` after reviewing the
  changelog of the upstream repository.

## Privacy defaults in this folder

`options.json` sets `route_search: false`. With the option off the app never
talks to OpenStreetMap, so coordinates stay in the house. Turning it on sends the
endpoints of a route to `nominatim.openstreetmap.org` and
`routing.openstreetmap.de` — a deliberate choice, made per install.

## Before you expose it

- Put it behind TLS if it leaves the tailnet. Basic auth over plain HTTP is a
  password in every request.
- Keep `FT_PROXY_SECRET` out of `docker inspect` output where possible (a compose
  `.env` is readable by root on the host, which is normal for a service secret).
- The app runs as root inside a `FROM scratch` image: no shell, no package
  manager, nothing to log into. A `user:` in compose is still better if the
  volume permissions allow it.
