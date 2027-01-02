package engine

import (
	"net/http"
	"strings"
)

// Headers a visitor could use to pretend to be someone else, or to make an app
// answer for a different path than the one that was checked. Every name here is
// one that some app believes when it comes from its proxy.
var spoofable = map[string]bool{}

func init() {
	for _, k := range []string{
		// Who the visitor is, by address.
		"Forwarded", "X-Forwarded", "X-Real-Ip", "X-Client-Ip", "Client-Ip", "X-Cluster-Client-Ip", "True-Client-Ip", "Cf-Connecting-Ip", "Cf-Connecting-Ipv6",
		"Fastly-Client-Ip", "X-Remote-Ip", "X-Remote-Addr", "X-Originating-Ip", "X-Proxyuser-Ip", "Wl-Proxy-Client-Ip", "Proxy-Client-Ip", "X-Envoy-External-Address",
		// Which page or site was asked for.
		"X-Original-Url", "X-Rewrite-Url", "X-Original-Uri", "X-Original-Host", "X-Original-Forwarded-For", "X-Host", "X-Middleware-Subrequest", "Proxy",
		// Who the visitor is, by account.
		"Auth-User", "X-Auth-User", "X-Authenticated-User", "X-User-Email",
	} {
		spoofable[k] = true
	}
}

// spoofablePrefixes are families of headers that sign-in proxies such as
// Authelia, Authentik, oauth2-proxy and Tailscale use to tell an app who has
// signed in. There is no such proxy here, so nobody else may claim them.
var spoofablePrefixes = []string{"X-Forwarded-", "Remote-", "X-Remote-", "X-Webauth-", "X-Auth-Request-", "X-Authentik-", "X-Authelia-", "X-Vouch-", "X-Pomerium-",
	"X-Goog-Authenticated-", "X-Ms-Client-Principal", "Tailscale-User-", "Oidc-", "Ssl-Client-", "X-Ssl-Client-"}

// plainName reports whether a header name is made of letters, digits and
// hyphens only. Many app servers turn every other character into the same
// thing as a hyphen, so that "X_Real_IP" overwrites "X-Real-IP". nginx and
// Apache drop such headers for the same reason.
func plainName(k string) bool {
	for i := 0; i < len(k); i++ {
		if c := k[i]; c != '-' && (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// stripSpoofed removes what a visitor must not be able to tell an app. Cloudflare
// Access describes the signed-in user in its own headers, which are kept only
// when the request came through a proxy the administrator trusts.
func stripSpoofed(h http.Header, trusted bool) {
	for k := range h {
		c := http.CanonicalHeaderKey(k)
		drop := !plainName(k) || spoofable[c] || (!trusted && strings.HasPrefix(c, "Cf-Access-"))
		for _, p := range spoofablePrefixes {
			drop = drop || strings.HasPrefix(c, p)
		}
		if drop {
			delete(h, k)
		}
	}
}
