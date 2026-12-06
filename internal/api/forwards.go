package api

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/desktop"
)

// Local port forwards (T8.D2 Decision 4): desktop mode only. Each forward
// listens on its own loopback port and carries connections through an SSH
// endpoint to a destination seen from that endpoint.

// Forwards opens port forwards (sshx).
type Forwards interface {
	OpenForward(ctx context.Context, actorID, workspaceID, hostID, endpointID string,
		opts sshx.ForwardOptions) (*sshx.Forward, error)
}

// ListenFunc opens a loopback listener on port (0 for a free one), with
// the same-user check (desktop.ListenLoopback), and returns
// desktop.ErrPortInUse for a taken port.
type ListenFunc func(ctx context.Context, port int) (net.Listener, error)

const (
	// maxForwards bounds the forwards that run at once.
	maxForwards = 16
	// minForwardPort is the lowest local port a user may choose.
	minForwardPort = 1024
	// forwardBodyBytes bounds a forward request.
	forwardBodyBytes = 1 << 10
)

var errForwardLimit = errors.New("too many port forwards")

type forwardHandlers struct {
	fw      Forwards // nil answers 500 (tests)
	listen  ListenFunc
	reg     *forwardRegistry
	logger  *slog.Logger
	checkIn time.Duration // zero: sshx.ForwardCheckInterval
}

func (h *forwardHandlers) register(rt *router) {
	rt.handle("POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/forwards", workspace(rbac.PermConnect),
		h.open)
	rt.handle("GET /api/workspaces/{workspace}/forwards", workspace(rbac.PermConnect), h.list)
	rt.handle("DELETE /api/workspaces/{workspace}/forwards/{id}", workspace(rbac.PermConnect), h.stop)
}

type forwardBody struct {
	LocalPort  int    `json:"localPort"`
	RemoteHost string `json:"remoteHost"`
	RemotePort int    `json:"remotePort"`
}

type forwardJSON struct {
	ID          string    `json:"id"`
	HostID      string    `json:"hostId"`
	EndpointID  string    `json:"endpointId"`
	LocalPort   int       `json:"localPort"`
	RemoteHost  string    `json:"remoteHost"`
	RemotePort  int       `json:"remotePort"`
	Started     time.Time `json:"started"`
	Connections int64     `json:"connections"`
}

func toForwardJSON(f *sshx.Forward) forwardJSON {
	c := f.Counts()
	return forwardJSON{ID: f.ID, HostID: f.HostID, EndpointID: f.EndpointID, LocalPort: f.LocalPort,
		RemoteHost: f.Destination.Host, RemotePort: f.Destination.Port, Started: f.Started, Connections: c.Connections}
}

// open starts a forward. The local port and destination are checked
// before anything listens; sshx checks connect, the seal and the pins and
// audits the start.
func (h *forwardHandlers) open(w http.ResponseWriter, r *http.Request) {
	ws, hostID, endpointID, ok := keyPath(w, r)
	if !ok {
		return
	}
	var body forwardBody
	if !decodeJSONMax(w, r, &body, forwardBodyBytes) {
		return
	}
	if body.LocalPort != 0 && (body.LocalPort < minForwardPort || body.LocalPort > 65535) {
		writeError(w, http.StatusBadRequest, "Choose a local port from 1024 to 65535, or 0 for any free port.")
		return
	}
	dest := sshx.Destination{Host: body.RemoteHost, Port: body.RemotePort}
	if sshx.ValidDestination(dest) != nil {
		writeError(w, http.StatusBadRequest, "The destination must be a lower-case host name or an IP address, "+
			"and a port from 1 to 65535.")
		return
	}
	if h.fw == nil || h.listen == nil {
		writeError(w, http.StatusInternalServerError, "Something went wrong. Try again.")
		return
	}
	sess, _ := sessionFrom(r.Context())
	live, _ := liveFrom(r.Context())
	slot, err := h.reg.reserve()
	if err != nil {
		writeError(w, http.StatusTooManyRequests, "At most 16 port forwards can run at once. Stop one first.")
		return
	}
	ln, err := h.listen(r.Context(), body.LocalPort)
	if err != nil {
		slot.release()
		if errors.Is(err, desktop.ErrPortInUse) {
			writeError(w, http.StatusConflict, "That local port is in use. Choose another one.")
			return
		}
		h.logger.Error("listening for a port forward", "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong. Try again.")
		return
	}
	f, err := h.fw.OpenForward(r.Context(), sess.User.ID, ws, hostID, endpointID, sshx.ForwardOptions{
		Listener: ln, Destination: dest, CheckInterval: h.checkIn,
		SessionCheck: func(ctx context.Context) error {
			_, err := live.check(ctx, false)
			return err
		}})
	if err != nil {
		slot.release()
		status, code, msg := sftpRefusal(err)
		if code == "internal" || errors.Is(err, sshx.ErrNotAudited) {
			h.logger.Error("opening a port forward", "err", err)
		}
		writeJSON(w, status, map[string]string{"error": msg, "code": code})
		return
	}
	slot.fill(&liveForward{f: f, userID: sess.User.ID, workspace: ws, session: live.key})
	writeJSON(w, http.StatusCreated, toForwardJSON(f))
}

// list answers the caller's forwards in the workspace.
func (h *forwardHandlers) list(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	sess, _ := sessionFrom(r.Context())
	out := []forwardJSON{}
	for _, lf := range h.reg.of(sess.User.ID, ws) {
		out = append(out, toForwardJSON(lf.f))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.Before(out[j].Started) })
	writeJSON(w, http.StatusOK, map[string]any{"forwards": out})
}

// stop ends one of the caller's forwards in the workspace; another user's
// or another workspace's answers 404.
func (h *forwardHandlers) stop(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	sess, _ := sessionFrom(r.Context())
	if !h.reg.stop(r.PathValue("id"), sess.User.ID, ws, sshx.EndClientClosed) {
		writeError(w, http.StatusNotFound, "No such port forward.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// liveForward is a running forward and whose it is.
type liveForward struct {
	f                          *sshx.Forward
	userID, workspace, session string
}

// forwardRegistry holds the running forwards. Each one is removed, and its
// end event written, when it ends: on its own, by stop, at lock or logout
// (closeSession) or at shutdown (closeAll).
type forwardRegistry struct {
	mu       sync.Mutex
	byID     map[string]*liveForward
	reserved int
	closing  bool
	wg       sync.WaitGroup
	logger   *slog.Logger
}

func newForwardRegistry(logger *slog.Logger) *forwardRegistry {
	return &forwardRegistry{byID: map[string]*liveForward{}, logger: logger}
}

// forwardSlot is a reserved place in the registry.
type forwardSlot struct {
	g    *forwardRegistry
	done bool
}

// reserve takes a place for a forward about to open, or errForwardLimit.
func (g *forwardRegistry) reserve() (*forwardSlot, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing || len(g.byID)+g.reserved >= maxForwards {
		return nil, errForwardLimit
	}
	g.reserved++
	g.wg.Add(1) // before closeAll can run wait; fill hands it to the watcher
	return &forwardSlot{g: g}, nil
}

func (s *forwardSlot) release() {
	s.g.mu.Lock()
	defer s.g.mu.Unlock()
	if !s.done {
		s.done = true
		s.g.reserved--
		s.g.wg.Done()
	}
}

// fill registers lf in the slot and watches it until it ends. During
// shutdown it is closed at once.
func (s *forwardSlot) fill(lf *liveForward) {
	g := s.g
	g.mu.Lock()
	s.done = true
	g.reserved--
	g.byID[lf.f.ID] = lf
	closing := g.closing
	g.mu.Unlock() // the slot's wg count passes to the watcher
	go func() {
		defer g.wg.Done()
		<-lf.f.Done()
		if err := lf.f.Close(lf.f.EndReason()); err != nil {
			g.logger.Error("closing a port forward", "err", err)
		}
		g.mu.Lock()
		delete(g.byID, lf.f.ID)
		g.mu.Unlock()
	}()
	if closing {
		_ = lf.f.Close(sshx.EndShutdown)
	}
}

func (g *forwardRegistry) of(userID, ws string) []*liveForward {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []*liveForward
	for _, lf := range g.byID {
		if lf.userID == userID && lf.workspace == ws {
			out = append(out, lf)
		}
	}
	return out
}

// stop ends the forward id if userID opened it in ws.
func (g *forwardRegistry) stop(id, userID, ws string, reason sshx.EndReason) bool {
	g.mu.Lock()
	lf, ok := g.byID[id]
	g.mu.Unlock()
	if !ok || lf.userID != userID || lf.workspace != ws {
		return false
	}
	_ = lf.f.Close(reason) // the watcher removes it
	return true
}

// end closes every forward matching keep for reason.
func (g *forwardRegistry) end(keep func(*liveForward) bool, reason sshx.EndReason) {
	g.mu.Lock()
	var hit []*liveForward
	for _, lf := range g.byID {
		if keep(lf) {
			hit = append(hit, lf)
		}
	}
	g.mu.Unlock()
	for _, lf := range hit {
		_ = lf.f.Close(reason)
	}
}

// closeSession ends every forward of the session named by ref.
func (g *forwardRegistry) closeSession(ref string) {
	g.end(func(lf *liveForward) bool { return lf.session == ref }, sshx.EndSessionEnded)
}

// closeAll ends every forward and refuses new ones.
func (g *forwardRegistry) closeAll() {
	g.mu.Lock()
	g.closing = true
	g.mu.Unlock()
	g.end(func(*liveForward) bool { return true }, sshx.EndShutdown)
}

// wait returns once every forward ended and wrote its end event, or when
// ctx ends.
func (g *forwardRegistry) wait(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
