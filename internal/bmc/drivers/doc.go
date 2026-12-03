// Package drivers contains the per-card login flows (iDRAC9, iDRAC8, iLO 5, iLO 6, Supermicro) behind a common Detect, Login, KeepAlive, Logout and RewriteResponse interface.
//
// T4.3 defined the part of the interface the session pool calls: Login,
// KeepAlive, Logout, LogoutRequest and Console. T4.4 adds Detect, Dropped,
// PanelLogin and RewriteResponse, and families of drivers per endpoint
// driver name, of which Detect picks one.
package drivers
