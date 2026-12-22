//go:build !desktop

package api

// registerLocalFiles does nothing: only the desktop build reaches this
// computer's files.
func (s *Server) registerLocalFiles(*router, *fileHandlers) {}
