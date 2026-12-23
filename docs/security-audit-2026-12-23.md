# Security audit — 2026-12-23

Scope: the code as it stands at `79ef588` (upstream `YuryFilipovich/ha-fitness-tracker`,
version 0.9.5), reviewed to answer one question: can this run safely on a container
install, outside the Supervisor?

Method: read the backend (72 Go files), the add-on packaging, the CI workflows and the
frontend entry point; grep for secrets, SQL built by concatenation, unbounded reads and
logging of personal data; build the image and exercise the auth path against a live
container.

## Summary

| # | Finding | Severity | Status |
|---|---|---|---|
| H-1 | Identity headers trusted on the strength of a peer address alone | High (in a standalone install) | **Fixed here** — optional shared secret |
| H-2 | `homeassistant_api: true` hands the app a full Home Assistant token | High (by design) | Accepted, documented |
| M-1 | Cross-site writes rely on `Sec-Fetch-Site`, no token | Medium | Accepted, documented |
| M-2 | JSON decode errors were echoed back, naming internal fields | Medium-low | **Fixed here** |
| M-3 | Route search sends coordinates to two public servers, on by default | Medium (privacy) | Default flipped in `standalone/` |
| L-1 | No rate limiting or login throttling | Low | Documented |
| L-2 | Container runs as root (`FROM scratch`, no shell) | Low | Documented |
| L-3 | No HSTS / X-Frame-Options — deliberate, ingress frames the app | Low | Documented |

Nothing found at critical: no secrets in the repository, no SQL built by concatenation,
no session state.

## H-1 — identity is bound to an address, not to a caller

`backend/internal/ingress/ingress.go` refuses any peer that is not
`FITNESS_ALLOWED_ADDR` (default `172.30.32.2`), then believes
`X-Remote-User-Id` / `X-Remote-User-Display-Name` from that peer.

In an app install this is sound: Home Assistant checks the login and the Supervisor
strips the copies a browser sends (`contributors.home-assistant.io/apps/guides/ingress`).
Outside that, the only thing between a container on the same bridge network and any
identity it likes is the peer address. `FITNESS_ALLOWED_ADDR` is a plain environment
variable, so "point it at the proxy" also means "trust anything that can reach the app
from the proxy's address".

**Fixed:** `ingress.Options.ProxySecret` (`FITNESS_PROXY_SECRET`). When set, a request
must carry `X-Ft-Proxy-Secret` matching it, compared with
`crypto/subtle.ConstantTimeCompare`, and the header is deleted before the request is
handled. `Guard(allowed, next)` still behaves exactly as before, so the app install is
untouched.

Verified on a live pair of containers:

| Request from the allowlisted address | Answer |
|---|---|
| no secret, `X-Remote-User-Id: dave` | `403` |
| wrong secret | `403` |
| right secret | `200 {"user":{"id":"dave","name":"Dave"},"person_id":null,...}` |

And through the shipped nginx proxy, with basic-auth credentials plus a client-supplied
`X-Remote-User-Id: attacker`:

```
GET /api/me  ->  {"user":{"id":"dave","name":"dave"},...}
```

The proxy replaced the header. That is the property the whole standalone design rests on:
`proxy_set_header` is unconditional in `standalone/nginx/default.conf.template`.

## H-2 — the app holds a Home Assistant token with full API access

`fitness_tracker/config.yaml` sets `homeassistant_api: true`, so the Supervisor injects
`SUPERVISOR_TOKEN` and the app calls `/api/states` with it
(`backend/internal/ha/ha.go`). That token can do anything the installing user can do,
not only read sensors. Supervisor tokens cannot be narrowed.

Any code execution or request-forgery bug in this app therefore escalates to household
control. The mitigations are structural, not inside this repository:

- in an app install, the app is on the Supervisor network only;
- standalone, use a dedicated Home Assistant user whose only purpose is this app, and a
  long-lived token for that user, so revocation is one delete;
- never put the app on a network with other tenants.

## M-1 — cross-site write protection without a token

Writes are refused when `Sec-Fetch-Site: cross-site`
(`ingress/ingress.go`). Browsers set that; nothing else does. With basic auth the
browser will attach credentials to a cross-site request, so an old client that omits the
header is not covered. There is no CSRF token and no `Origin` check.

Accepted rather than changed: adding a token to a JSON API this small is a bigger
change than the risk, and the app already sets `Content-Type: application/json`
on its answers, which a simple HTML form cannot produce. A reverse proxy can add
`limit_req` and an `Origin` check if the install is exposed more widely.

## M-2 — decode errors named internal fields

`web.Decode` answered `The request could not be read: json: unknown field "…"`, which
hands a stranger the shape of internal structs. **Fixed**: one generic sentence, with the
reason kept out of the response.

## M-3 — route search leaves the house

`journey.ServicesFromOptions` defaults to `route_search: true` against
`nominatim.openstreetmap.org` and `routing.openstreetmap.de`, and an absent options file
keeps that default. Turning it on sends the endpoints of a route — in practice a home
address — to two third parties.

**Changed for standalone:** `standalone/options.json` sets `route_search: false`. In an
app install the option is a switch in the Home Assistant UI, which is where it belongs.

## L-1 … L-3

- No rate limiting: basic auth in `standalone/` can be brute-forced by anything that can
  reach the port. Keep it on a tailnet, or add `limit_req` at the proxy.
- The image is `FROM scratch` with one static binary and a CA bundle, running as root.
  No shell, no package manager, nothing to log into; a `user:` in compose is still
  better when volume permissions allow it.
- No HSTS or `X-Frame-Options`: the app is meant to be framed by the Home Assistant
  ingress panel. Set both at whatever terminates TLS.

## What was checked and found sound

- **No secrets in the repository.** `git grep` for passwords, keys and private keys
  finds only CI's `${{ secrets.GITHUB_TOKEN }}` and test fixtures.
- **SQL is parameterised throughout** — 112 `Query`/`Exec`/`QueryRow` call sites, and the
  only `Sprintf` near a query formats a user-facing message, not SQL.
- **Request bodies are bounded**: 1 MiB for JSON (`web.maxBody`), GPX uploads through
  `MaxBytesReader`, Home Assistant answers through `io.LimitReader`, route downloads at
  64 MiB.
- **No session state**, so no fixation or session theft: identity arrives per request.
- **Per-profile authorisation exists** where it matters: `MayDecide` refuses changes to a
  profile that belongs to another login, and the custom-CSS route repeats the check.
- **CSP is strict** (`default-src 'self'`, `object-src 'none'`, `base-uri 'self'`), which
  is also what makes stored custom CSS survivable.
- **CI is least-privilege**: `contents: read` on both jobs, no deploy tokens beyond
  `GITHUB_TOKEN`.
- **One direct dependency** (`modernc.org/sqlite`, pure Go, no CGO).

## Changes in this branch

1. `backend/internal/ingress/ingress.go` — `Options{Allowed, ProxySecret}`,
   `GuardOptions`, constant-time secret compare, header removed after the check.
   `Guard` keeps its signature.
2. `backend/internal/ingress/ingress_test.go` — `TestGuardOptionsProxySecret`: no
   secret → 403, wrong secret → 403, right secret → 200 with the named user.
3. `backend/main.go` — passes `FITNESS_PROXY_SECRET`.
4. `backend/internal/web/web.go` — decode errors no longer echoed.
5. `standalone/` — compose file, nginx template, `options.json` with route search off,
   and a README that states the threat model.

## Evidence

- `go test ./internal/ingress/ ./internal/web/` — pass.
- `docker build -f fitness_tracker/Dockerfile .` — image builds (Go 1.27, Node 22).
- Live pair of containers on a `172.30.32.0/24` network: the three-row table above, and
  the spoofed-identity attempt through the proxy.
