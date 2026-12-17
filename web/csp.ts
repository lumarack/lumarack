// The page's connect-src (T91). The server build and the Windows desktop
// build talk to their own origin only. The macOS and Linux desktop builds
// (LUMARACK_DESKTOP_WS=1 at build time) also open the terminal's WebSocket
// on the loopback listener, ws://127.0.0.1:<port>: the port is chosen at
// launch and the CSP is fixed at build time, hence the wildcard port. The
// controls on that socket are the single-use ticket bound to the session,
// route and app origin, and the peer check, not the CSP. This is never set
// for the server build.
type Source = 'self' | `ws://127.0.0.1:*`;

export function connectSrc(env: Record<string, string | undefined>): Source[] {
  return env.LUMARACK_DESKTOP_WS === "1"
    ? ["self", "ws://127.0.0.1:*"]
    : ["self"];
}
