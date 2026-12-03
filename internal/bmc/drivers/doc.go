// Package drivers contains the per-card login flows (iDRAC9, iDRAC8, iLO 5, iLO 6, Supermicro) behind a common Detect, Login, KeepAlive, Logout and RewriteResponse interface.
//
// T4.3 defines the part of the interface the session pool calls: Login,
// KeepAlive, Logout and LogoutRequest. Detect and RewriteResponse come
// with their first caller (T4.4). No driver is registered before T4.4, so
// every endpoint stays in T4.2's proxy-only mode until then.
package drivers
