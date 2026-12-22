//go:build !desktop

package api

// registerLocalTerminal does nothing: only the desktop build has local
// shells.
func (s *Server) registerLocalTerminal(*router, *terminalHandlers) {}
