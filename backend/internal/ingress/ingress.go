// Package ingress guards the web server and reads who is logged in.
//
// Home Assistant checks the login, then its Supervisor forwards the request
// from one fixed address and names the user in X-Remote-User-* headers. The
// Supervisor removes copies of those headers sent by a browser, so they can be
// trusted once the address has been checked.
// https://contributors.home-assistant.io/apps/guides/ingress/
package ingress

import (
	"context"
	"crypto/subtle"
	"net/http"
	"net/netip"

	"github.com/YuryFilipovich/ha-fitness-tracker/backend/internal/web"
)

// SupervisorAddr is the only address that may reach the app.
var SupervisorAddr = netip.MustParseAddr("172.30.32.2")

// ProxySecretHeader is the extra check a standalone install uses. Behind an
// authenticating proxy the allowlisted address is a container on a shared
// network, and anything else on that network could reach the app from the same
// address space and name any user it likes. A secret that only the proxy knows
// closes that.
const ProxySecretHeader = "X-Ft-Proxy-Secret"

// Options say who may reach the app and how much of the login can be believed.
type Options struct {
	// Allowed is the only peer address that may reach the app: the Home
	// Assistant Supervisor, or the authenticating proxy of a standalone install.
	Allowed netip.Addr
	// ProxySecret is empty in an app install, where the Supervisor strips the
	// X-Remote-User-* headers a browser sends before forwarding. When set, a
	// request must also carry ProxySecretHeader with this value.
	ProxySecret string
}

// User is the Home Assistant account behind a request.
type User struct {
	ID   string `json:"id"`
	Name string `json:"name"` // display name, else username, else empty
}

type userKey struct{}

// Guard refuses requests that do not come from allowed, refuses writes started
// by another website, and stores the user in the request context.
func Guard(allowed netip.Addr, next http.Handler) http.Handler {
	return GuardOptions(Options{Allowed: allowed}, next)
}

// GuardOptions is Guard with an optional shared secret for a standalone install.
func GuardOptions(o Options, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || peer.Addr().Unmap() != o.Allowed {
			web.Error(w, http.StatusForbidden, "Open this app from Home Assistant.")
			return
		}
		if o.ProxySecret != "" {
			sent := r.Header.Get(ProxySecretHeader)
			if subtle.ConstantTimeCompare([]byte(sent), []byte(o.ProxySecret)) != 1 {
				web.Error(w, http.StatusForbidden, "Open this app from Home Assistant.")
				return
			}
			// Nothing below this line needs the secret again.
			r.Header.Del(ProxySecretHeader)
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			web.Error(w, http.StatusForbidden, "Requests from other websites are not accepted.")
			return
		}
		if id := r.Header.Get("X-Remote-User-Id"); id != "" {
			u := User{ID: id, Name: r.Header.Get("X-Remote-User-Display-Name")}
			if u.Name == "" {
				u.Name = r.Header.Get("X-Remote-User-Name")
			}
			r = r.WithContext(context.WithValue(r.Context(), userKey{}, u))
		}
		next.ServeHTTP(w, r)
	})
}

// UserFrom returns the logged-in user, or false if Home Assistant sent none.
func UserFrom(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(userKey{}).(User)
	return u, ok
}
