package api

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// maxForwardedFor bounds the X-Forwarded-For entries the server looks at; a
// longer chain is ignored and the remote address is used.
const maxForwardedFor = 32

// clientInfoKey is the request context key for clientInfo.
type clientInfoKey struct{}

// clientInfo is what the server believes about the client of a request.
type clientInfo struct {
	// addr is the client address: the remote address, or the address a
	// trusted proxy forwarded.
	addr string
	// https reports whether the client reached the server over HTTPS:
	// the server's own TLS, or a trusted proxy that says so.
	https bool
}

// forwardedClient decides the client address and scheme of each request
// and stores them in its context. Only a request whose remote address is in
// trusted may set them, through X-Forwarded-For and X-Forwarded-Proto; from
// any other address those headers are ignored, not refused, so a wrong proxy
// list degrades to the remote address (T1.7b). X-Forwarded-Host is never
// read: the Host allowlist applies to the Host the server receives (T22).
func forwardedClient(trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := clientInfo{addr: remoteHost(r.RemoteAddr), https: r.TLS != nil}
		if remote, ok := parseAddr(info.addr); ok && trustedAddr(trusted, remote) {
			if fwd, ok := forwardedFor(r.Header.Values("X-Forwarded-For"), trusted); ok {
				info.addr = fwd.String()
			}
			if proto, ok := forwardedProto(r.Header.Values("X-Forwarded-Proto")); ok {
				info.https = proto == "https"
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientInfoKey{}, info)))
	})
}

// proxyOnly refuses, before anything else, requests that do not come from
// a trusted proxy or a loopback address. It guards a plain-HTTP listener
// behind a TLS-terminating proxy, so a browser that reaches it directly
// never gets the login or setup page to type secrets into (G8, T5, T39).
func proxyOnly(trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote, ok := parseAddr(remoteHost(r.RemoteAddr))
		if !ok || (!remote.IsLoopback() && !trustedAddr(trusted, remote)) {
			w.Header().Set("Connection", "close")
			writeError(w, http.StatusForbidden, "Connect to this server through its HTTPS reverse proxy.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requestClient returns the request's clientInfo; without forwardedClient
// in front (handler tests) it is the remote address and the connection's
// scheme.
func requestClient(r *http.Request) clientInfo {
	if info, ok := r.Context().Value(clientInfoKey{}).(clientInfo); ok {
		return info
	}
	return clientInfo{addr: remoteHost(r.RemoteAddr), https: r.TLS != nil}
}

// remoteHost strips the port from a remote address.
func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// parseAddr parses an IP address without a zone; IPv4-mapped IPv6
// addresses become IPv4.
func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func trustedAddr(trusted []netip.Prefix, a netip.Addr) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// forwardedFor returns the client address from the X-Forwarded-For values,
// read as one list from the right: trusted proxies are skipped and the
// first other entry is the client. If every entry is trusted, the leftmost
// is. Entries left of the client are the client's own and are not read. It
// reports false, and the remote address stays, when an entry it reads is
// not a plain IP address, the list is empty, or more than maxForwardedFor
// entries are trusted proxies.
func forwardedFor(values []string, trusted []netip.Prefix) (netip.Addr, bool) {
	var entries []string
	for _, v := range values {
		entries = append(entries, strings.Split(v, ",")...)
	}
	var last netip.Addr
	for i, read := len(entries)-1, 0; i >= 0; i, read = i-1, read+1 {
		if read == maxForwardedFor {
			return netip.Addr{}, false
		}
		a, ok := parseAddr(strings.TrimSpace(entries[i]))
		if !ok {
			return netip.Addr{}, false
		}
		if !trustedAddr(trusted, a) {
			return a, true
		}
		last = a
	}
	return last, last.IsValid()
}

// forwardedProto returns the scheme from a single X-Forwarded-Proto value,
// which must be exactly "https" or "http".
func forwardedProto(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	switch v := strings.ToLower(strings.TrimSpace(values[0])); v {
	case "https", "http":
		return v, true
	}
	return "", false
}

// ClientAddr returns the client address the server believes for r: the
// remote address, or the one a trusted proxy forwarded. The BMC proxy
// records it in its audit events.
func ClientAddr(r *http.Request) string { return requestClient(r).addr }
