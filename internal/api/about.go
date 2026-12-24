package api

import "net/http"

// about answers which version this is (R0.14, T183). It needs a session: the
// login page and an anonymous caller never learn it.
func (s *Server) about(w http.ResponseWriter, _ *http.Request) {
	v := s.cfg.Version
	if v == "" {
		v = "unknown"
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"version": v})
}
