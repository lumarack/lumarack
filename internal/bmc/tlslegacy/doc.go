// Package tlslegacy is Lumarack's TLS client for BMC and HTTPS endpoints,
// and the only package that may enable legacy protocols and ciphers
// (AGENTS.md rule 5). It offers a modern and a legacy client profile, pins
// a certificate's public key (SPKI SHA-256) inside the handshake, and builds
// an HTTP client that only talks to one pinned endpoint. It holds no server
// code; the application's own HTTPS server keeps modern defaults, which
// quarantine_test.go enforces for the rest of the module.
package tlslegacy
