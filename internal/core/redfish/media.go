package redfish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Audit actions of virtual media attempts (T9.9 Decision 7). Details
// never hold a token, its hash, a prefix of either, or an image URL.
const (
	ActionMediaInsert = "vmedia.insert"
	ActionMediaEject  = "vmedia.eject"
	ActionMediaBoot   = "vmedia.boot"
)

// Media types a slot may offer. Only these are kept: an ISO needs CD or
// DVD, a disk image (.img) USBStick (T9.9 Decision 5).
const (
	MediaCD       = "CD"
	MediaDVD      = "DVD"
	MediaUSBStick = "USBStick"
)

// MediaTypes are the media types Lumarack offers, in order.
var MediaTypes = []string{MediaCD, MediaDVD, MediaUSBStick}

// Virtual media bounds (T9.9 Decisions 3, 5 and 6).
const (
	// mediaUserMax bounds one user's media actions a minute; the endpoint
	// gap and one action in flight are as for power.
	mediaUserMax = 10
	// mediaTimeout bounds one media action, inside the API's request bound.
	mediaTimeout = 25 * time.Second
	// listUserMax bounds one user's slot reads a minute; listTimeout
	// bounds one.
	listUserMax = 30
	listTimeout = 20 * time.Second
	// MaxMediaURL bounds an operator URL.
	MaxMediaURL = 2 << 10
	// DefaultMediaTTL, MinMediaTTL and MaxMediaTTL bound a library
	// image's token (as internal/vmedia does).
	DefaultMediaTTL = 4 * time.Hour
	MinMediaTTL     = time.Minute
	MaxMediaTTL     = 24 * time.Hour
)

// Token revocation reasons this service gives the token store.
const (
	RevokeEject        = "eject"
	RevokeInsertFailed = "insert_failed"
	RevokeSlotReused   = "slot_reused"
)

// ActionMediaRead is the audit action of a live slot read: it connects to
// the BMC with the user's credential (G4; T9.9b review M2).
const ActionMediaRead = "vmedia.read"

// Virtual media errors. They hold no BMC text.
var (
	// ErrInvalidMedia: the system, slot, image, URL or lifetime is not
	// valid.
	ErrInvalidMedia = errors.New("the system, slot, image, URL or lifetime is not valid")
	// ErrNoLibrary: built-in image serving is off.
	ErrNoLibrary = errors.New("built-in image serving is off")
	// ErrNoImage: the image is not in the library.
	ErrNoImage = errors.New("the image is not in the library")
	// ErrMediaAddress: the endpoint's address cannot be served an image.
	ErrMediaAddress = errors.New("the endpoint's address cannot be served an image")
	// ErrMediaTooMany: too many live image tokens.
	ErrMediaTooMany = errors.New("too many live virtual media tokens")
	// ErrMediaNotOffered: the BMC offers no such slot, media type or
	// action.
	ErrMediaNotOffered = errors.New("the BMC does not offer this virtual media slot or action")
	// ErrMediaInserted: the slot already holds media.
	ErrMediaInserted = errors.New("the slot already holds media; eject it first")
	// ErrMediaRefused: the BMC refused the action.
	ErrMediaRefused = errors.New("the BMC refused the virtual media action")
	// ErrConfirm: the host is in prod and its name was not typed.
	ErrConfirm = errors.New("the host is in prod; type its name to confirm")
)

// MediaURL is an image URL: a library URL carries a token, an operator URL
// may carry a signed query. It prints as "[redacted]" in logs, errors and
// JSON; Reveal returns it, for the InsertMedia call only (T9.9 M6).
type MediaURL struct{ s string }

// NewMediaURL wraps u.
func NewMediaURL(u string) MediaURL { return MediaURL{u} }

// Reveal returns the URL.
func (u MediaURL) Reveal() string { return u.s }

// String redacts the URL.
func (MediaURL) String() string { return "[redacted]" }

// GoString redacts the URL.
func (MediaURL) GoString() string { return "[redacted]" }

// LogValue redacts the URL.
func (MediaURL) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// MarshalJSON redacts the URL.
func (MediaURL) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

// MarshalText redacts the URL.
func (MediaURL) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

// MediaSlot is one virtual media slot as the BMC shows it. The BMC's
// Image is never kept: a Lumarack image shows as its name and token ID,
// anything else as its URL's host only.
type MediaSlot struct {
	ID         string   `json:"id"`
	MediaTypes []string `json:"media_types"`
	Inserted   bool     `json:"inserted"`
	Image      string   `json:"image,omitempty"`
	TokenID    string   `json:"token_id,omitempty"`
	Host       string   `json:"host,omitempty"`
}

// TokenMatch matches a BMC's Image against the endpoint's live tokens by
// SHA-256: the token ID and image name of a Lumarack URL, or ok false.
type TokenMatch func(imageURL string) (tokenID, image string, ok bool)

// MediaSource is the image an insert mounts. URL is called once, after
// the slot is read and checked, just before the InsertMedia POST, so a
// token is issued only for an insert that can be sent.
type MediaSource struct {
	// USB is set for a disk image, which needs a USBStick slot; anything
	// else needs CD or DVD.
	USB bool
	URL func(ctx context.Context) (MediaURL, error)
}

// MediaReader acts on a BMC's virtual media through Redfish as a user,
// over the actor's own pinned client and credential (T9.9 Decision 5).
// internal/bmc/redfish implements it. Each returns the host's resolved
// BMC profile once read. The caller checks power.
type MediaReader interface {
	// MediaSlots reads the slots of system that offer a media type of
	// MediaTypes.
	MediaSlots(ctx context.Context, actorID string, t Target, system string, match TokenMatch) (string, []MediaSlot, error)
	// InsertMedia mounts src read-only in slot.
	InsertMedia(ctx context.Context, actorID string, t Target, system, slot string, src MediaSource) (string, error)
	// EjectMedia ejects slot, returning it as read before the eject.
	EjectMedia(ctx context.Context, actorID string, t Target, system, slot string, match TokenMatch) (string, MediaSlot, error)
	// BootOnce sets system's one-time boot override to Cd. It returns
	// the CD and DVD slots that hold media, read before, best effort.
	BootOnce(ctx context.Context, actorID string, t Target, system string, match TokenMatch) (string, []MediaSlot, error)
}

// LibraryImage is one image of the built-in library.
type LibraryImage struct {
	Name       string    `json:"name"`
	Size       int64     `json:"size"`
	ModTime    time.Time `json:"modified_at"`
	SHA256     string    `json:"sha256,omitempty"`
	HashFailed bool      `json:"hash_failed,omitempty"`
}

// MediaToken is an issued token: ID is its store row's random ID.
type MediaToken struct {
	ID      string
	URL     MediaURL
	Image   LibraryImage
	Scheme  string
	Expires time.Time
}

// MediaTokens is the built-in image library and token store.
// internal/vmedia implements it. It checks no permission.
type MediaTokens interface {
	Images(ctx context.Context) ([]LibraryImage, error)
	Scheme() string
	// Issue issues a token for image, bound to slot ("<system>/<slot>").
	// It returns ErrNoImage, ErrInvalidMedia (lifetime), ErrNotFound
	// (endpoint), ErrMediaAddress or ErrMediaTooMany for refusals.
	Issue(ctx context.Context, userID, workspaceID, endpointID, slot, image string, ttl time.Duration) (MediaToken, error)
	// RevokeSlot revokes every live token of the endpoint's slot and
	// returns their IDs.
	RevokeSlot(ctx context.Context, userID, workspaceID, endpointID, slot, reason string) ([]string, error)
	// Revoke revokes a token of the workspace; one already gone is not an
	// error.
	Revoke(ctx context.Context, userID, workspaceID, tokenID, reason string) error
	Match(workspaceID, endpointID, imageURL string) (tokenID, image string, ok bool)
}

// Hosts reads a host and its endpoints with no permission check, for the
// prod confirmation, and lists the IDs of the hosts a visible set shows, for
// Statuses (T10.1b2b). *inventory.Service implements it.
type Hosts interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	VisibleHostIDs(ctx context.Context, vis rbac.VisibleSet) (map[string]bool, error)
}

// EnableMedia turns on the virtual media actions over the collector's
// Reader, which must implement MediaReader. tokens is nil when built-in
// serving is off: only operator URLs can be mounted then. Call it before
// the service serves requests.
func (s *Service) EnableMedia(tokens MediaTokens, hosts Hosts) {
	mr, _ := s.c.reader.(MediaReader)
	s.media, s.tokens, s.hosts = mr, tokens, hosts
	s.llim = newLimitsWith(0, listUserMax)
}

// MediaLibrary is the image library as the insert dialog shows it.
type MediaLibrary struct {
	// Enabled is false when built-in serving is off.
	Enabled bool
	// Scheme is "https", or "http" when the operator opted into plain
	// HTTP, which the dialog warns about.
	Scheme string
	Images []LibraryImage
}

// MediaImages lists the library for a user with view (T9.9 Decision 2).
// A folder-scoped member lists it (T10.1c) only when they hold power on at
// least one host they can see, the permission an insert needs; otherwise
// the list is empty, as for a member with nothing visible. vis is the
// request's visible set (the router reads it for scoped routes).
func (s *Service) MediaImages(ctx context.Context, actorID, workspaceID string, vis rbac.VisibleSet) (MediaLibrary, error) {
	if vis.Scoped() {
		if vis.WorkspaceID() != workspaceID {
			return MediaLibrary{}, rbac.ErrForbidden
		}
		err := rbac.CheckSomeHost(ctx, s.authz, actorID, rbac.PermPower, workspaceID)
		switch {
		case err == nil:
		case errors.Is(err, rbac.ErrNotVisible), errors.Is(err, rbac.ErrScoped), errors.Is(err, rbac.ErrForbidden):
			return MediaLibrary{Images: []LibraryImage{}}, nil
		default:
			return MediaLibrary{}, err
		}
	} else if err := s.authz.Authorize(ctx, actorID, rbac.PermView, workspaceID); err != nil {
		return MediaLibrary{}, err
	}
	if s.tokens == nil {
		return MediaLibrary{Images: []LibraryImage{}}, nil
	}
	list, err := s.tokens.Images(ctx)
	if err != nil {
		return MediaLibrary{}, err
	}
	if list == nil {
		list = []LibraryImage{}
	}
	return MediaLibrary{Enabled: true, Scheme: s.tokens.Scheme(), Images: list}, nil
}

// match binds the token store's Match to one endpoint.
func (s *Service) match(workspaceID, endpointID string) TokenMatch {
	return func(raw string) (string, string, bool) {
		if s.tokens == nil {
			return "", "", false
		}
		return s.tokens.Match(workspaceID, endpointID, raw)
	}
}

// MediaSlots reads a BMC endpoint's virtual media slots live, as actorID
// with power: over the actor's pinned client and credential. Each read
// that reaches the reader is audited as vmedia.read (G4), refusals before
// it through the gate; reads are bounded to one in flight per endpoint
// and 30 per user a minute.
func (s *Service) MediaSlots(ctx context.Context, actorID, workspaceID, hostID, endpointID, system string) ([]MediaSlot, error) {
	ev := s.mediaEvent(ActionMediaRead, actorID, workspaceID, hostID, endpointID, system, "")
	if err := s.mediaAuthz(ctx, &ev, workspaceID, hostID); err != nil {
		return nil, err
	}
	if !ValidSystemID(system) {
		return nil, s.refuse(ctx, ev, "invalid", ErrInvalidMedia)
	}
	id := entryID{ws: workspaceID, host: hostID, ep: endpointID}
	if s.c.authHeld(id) {
		return nil, s.refuse(ctx, ev, "auth_failed", ErrAuth)
	}
	if !s.begin() {
		return nil, s.refuse(ctx, ev, "closing", ErrClosing)
	}
	defer s.wg.Done()
	if err := s.llim.admit(actorID, id, s.c.now()); err != nil {
		return nil, s.refuse(ctx, ev, mediaReason(err), err)
	}
	defer s.llim.done(id, false)
	rctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	profile, slots, err := s.media.MediaSlots(rctx, actorID, s.target(id), system, s.match(workspaceID, endpointID))
	if profile != "" {
		ev.Details["profile"] = profile
	}
	if err != nil {
		if errors.Is(err, ErrNotBMC) {
			err = ErrNotFound
		}
		if errors.Is(err, ErrAuth) {
			s.c.authFailed(id)
		}
		return nil, s.record(ctx, ev, mediaReason(err), err)
	}
	ev.Result = "success"
	if err := s.record(ctx, ev, "", nil); err != nil {
		return nil, err
	}
	if slots == nil {
		slots = []MediaSlot{}
	}
	return slots, nil
}

func (s *Service) target(id entryID) Target {
	return Target{WorkspaceID: id.ws, HostID: id.host, EndpointID: id.ep}
}

// InsertRequest is an insert: exactly one of Image (a library image) and
// URL (an operator URL). TTL is a library token's lifetime, 0 for the
// default.
type InsertRequest struct {
	System, Slot string
	Image, URL   string
	TTL          time.Duration
}

// Inserted is what an insert mounted. TokenID, Image, SHA256 and Expires
// are set for a library image, Host for an operator URL.
type Inserted struct {
	Scheme  string
	TokenID string
	Image   string
	SHA256  string
	Expires time.Time
	Host    string
}

// imageName is internal/vmedia's library name pattern, so only names the
// library could list are recorded.
var imageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(iso|img)$`)

// operatorURL checks an operator URL (T9.9 Decision 6): http or https, at
// most 2 KiB, no userinfo or fragment, a host that is a DNS name or IP
// literal, a port from 1 to 65535. It returns the URL, its host and the
// SHA-256 of the whole URL.
func operatorURL(raw string) (scheme, host, sum string, ok bool) {
	if raw == "" || len(raw) > MaxMediaURL {
		return "", "", "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return "", "", "", false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Opaque != "" ||
		u.Fragment != "" || strings.Contains(raw, "#") {
		return "", "", "", false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return "", "", "", false
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return "", "", "", false
	}
	h, err := inventory.CleanAddress(u.Hostname())
	if err != nil || h == "" {
		return "", "", "", false
	}
	d := sha256.Sum256([]byte(raw))
	return u.Scheme, h, hex.EncodeToString(d[:]), true
}

// usbImage reports whether a name or URL path names a disk image.
func usbImage(name string) bool { return strings.HasSuffix(strings.ToLower(name), ".img") }

// InsertMedia mounts a library image or an operator URL read-only in a
// slot of a BMC endpoint, as actorID with power (T9.9 Decisions 3, 5 and
// 6). A library image's token is issued only after the slot is read and
// checked, and revoked when the insert fails. Every attempt is audited as
// vmedia.insert with the image name and its SHA-256, or the URL's host and
// the URL's SHA-256; never the token or the URL.
func (s *Service) InsertMedia(ctx context.Context, actorID, workspaceID, hostID, endpointID string, req InsertRequest) (Inserted, error) {
	ev := s.mediaEvent(ActionMediaInsert, actorID, workspaceID, hostID, endpointID, req.System, req.Slot)
	if err := s.mediaAuthz(ctx, &ev, workspaceID, hostID); err != nil {
		return Inserted{}, err
	}
	var out Inserted
	lib := req.Image != ""
	var rawURL string
	switch {
	case lib && req.URL == "" && imageName.MatchString(req.Image):
		ev.Details["image"] = req.Image
		if s.tokens != nil {
			out.Scheme = s.tokens.Scheme()
			ev.Details["scheme"] = out.Scheme
		}
	case !lib && req.URL != "":
		scheme, host, sum, ok := operatorURL(req.URL)
		if !ok {
			return Inserted{}, s.refuse(ctx, ev, "invalid", ErrInvalidMedia)
		}
		rawURL = req.URL
		out.Scheme, out.Host = scheme, host
		ev.Details["scheme"], ev.Details["url_host"], ev.Details["url_sha256"] = scheme, host, sum
	default:
		return Inserted{}, s.refuse(ctx, ev, "invalid", ErrInvalidMedia)
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = DefaultMediaTTL
	}
	if !ValidSystemID(req.System) || !ValidSystemID(req.Slot) || (lib && (ttl < MinMediaTTL || ttl > MaxMediaTTL)) {
		return Inserted{}, s.refuse(ctx, ev, "invalid", ErrInvalidMedia)
	}
	if lib && s.tokens == nil {
		return Inserted{}, s.refuse(ctx, ev, "no_library", ErrNoLibrary)
	}
	var issued *MediaToken
	src := MediaSource{USB: usbImage(req.Image)}
	if lib {
		src.URL = func(ctx context.Context) (MediaURL, error) {
			// The BMC shows the slot empty: tokens issued for it before
			// are stale (T9.9b review L2).
			if _, err := s.tokens.RevokeSlot(ctx, actorID, workspaceID, endpointID, slotKey(req.System, req.Slot),
				RevokeSlotReused); err != nil {
				return MediaURL{}, err
			}
			tok, err := s.tokens.Issue(ctx, actorID, workspaceID, endpointID, slotKey(req.System, req.Slot), req.Image, ttl)
			if err != nil {
				return MediaURL{}, err
			}
			issued = &tok
			return tok.URL, nil
		}
	} else {
		if u, err := url.Parse(rawURL); err == nil {
			src.USB = usbImage(u.Path)
		}
		src.URL = func(context.Context) (MediaURL, error) { return NewMediaURL(rawURL), nil }
	}
	reached, err := s.mediaRun(ctx, &ev, actorID, workspaceID, hostID, endpointID, func(ctx context.Context, t Target) (string, error) {
		return s.media.InsertMedia(ctx, actorID, t, req.System, req.Slot, src)
	})
	if issued != nil {
		out.TokenID, out.Image, out.SHA256, out.Expires = issued.ID, issued.Image.Name, issued.Image.SHA256, issued.Expires
		ev.Details["token_id"], ev.Details["expires_at"] = issued.ID, issued.Expires.UTC().Format(time.RFC3339)
		if issued.Image.SHA256 != "" {
			ev.Details["image_sha256"] = issued.Image.SHA256
		}
		if err != nil {
			// The insert may not have mounted it: the token goes (fail
			// closed).
			if rerr := s.tokens.Revoke(context.WithoutCancel(ctx), actorID, workspaceID, issued.ID, RevokeInsertFailed); rerr != nil {
				ev.Details["revoke_failed"] = true
				err = errors.Join(err, rerr)
			}
		}
	}
	if err != nil {
		return Inserted{}, s.finish(ctx, ev, reached, err)
	}
	ev.Result = "success"
	if err := s.record(ctx, ev, "", nil); err != nil {
		return Inserted{}, err
	}
	return out, nil
}

// slotKey names a slot for the token store.
func slotKey(system, slot string) string { return system + "/" + slot }

// EjectMedia ejects a slot of a BMC endpoint as actorID with power. Once
// the reader ran, every token issued for the slot is revoked whatever the
// BMC answered or showed, and so is the token its Image matched, so an
// eject never leaves the slot's token live (T9.9b review M1). Every
// attempt is audited as vmedia.eject.
func (s *Service) EjectMedia(ctx context.Context, actorID, workspaceID, hostID, endpointID, system, slot string) error {
	ev := s.mediaEvent(ActionMediaEject, actorID, workspaceID, hostID, endpointID, system, slot)
	if err := s.mediaAuthz(ctx, &ev, workspaceID, hostID); err != nil {
		return err
	}
	if !ValidSystemID(system) || !ValidSystemID(slot) {
		return s.refuse(ctx, ev, "invalid", ErrInvalidMedia)
	}
	var before MediaSlot
	reached, err := s.mediaRun(ctx, &ev, actorID, workspaceID, hostID, endpointID, func(ctx context.Context, t Target) (string, error) {
		p, b, err := s.media.EjectMedia(ctx, actorID, t, system, slot, s.match(workspaceID, endpointID))
		before = b
		return p, err
	})
	if reached && s.tokens != nil {
		rctx := context.WithoutCancel(ctx)
		ids, rerr := s.tokens.RevokeSlot(rctx, actorID, workspaceID, endpointID, slotKey(system, slot), RevokeEject)
		// Tried even when RevokeSlot failed: its failures stop their tokens
		// all the same, and this token is another one.
		if before.TokenID != "" && !slices.Contains(ids, before.TokenID) {
			rerr = errors.Join(rerr, s.tokens.Revoke(rctx, actorID, workspaceID, before.TokenID, RevokeEject))
			ids = append(ids, before.TokenID)
		}
		if rerr != nil {
			ev.Details["revoke_failed"] = true
			err = errors.Join(err, rerr)
		}
		if before.TokenID == "" && len(ids) > 0 {
			before.TokenID = ids[0]
		}
	}
	describeSlot(&ev, before)
	if err != nil {
		return s.finish(ctx, ev, reached, err)
	}
	ev.Result = "success"
	return s.record(ctx, ev, "", nil)
}

// BootMedia sets a System's one-time boot override to Cd as actorID with
// power. On a host whose environment is prod, confirm must be the host's
// name (T9.9 Decision 5). Every attempt is audited as vmedia.boot.
func (s *Service) BootMedia(ctx context.Context, actorID, workspaceID, hostID, endpointID, system, confirm string) error {
	ev := s.mediaEvent(ActionMediaBoot, actorID, workspaceID, hostID, endpointID, system, "")
	if err := s.mediaAuthz(ctx, &ev, workspaceID, hostID); err != nil {
		return err
	}
	if !ValidSystemID(system) {
		return s.refuse(ctx, ev, "invalid", ErrInvalidMedia)
	}
	if s.hosts == nil {
		return s.record(ctx, ev, "error", errors.New("no host reader configured"))
	}
	hv, _, err := s.hosts.Host(ctx, workspaceID, hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return s.refuse(ctx, ev, "not_found", ErrNotFound)
	}
	if err != nil {
		return s.record(ctx, ev, "error", err)
	}
	if env := hv.Environment.Value; env != nil && *env == "prod" {
		ev.Details["environment"] = *env
		if confirm != hv.Name {
			return s.refuse(ctx, ev, "confirm", ErrConfirm)
		}
	}
	var mounted []MediaSlot
	reached, err := s.mediaRun(ctx, &ev, actorID, workspaceID, hostID, endpointID, func(ctx context.Context, t Target) (string, error) {
		p, m, err := s.media.BootOnce(ctx, actorID, t, system, s.match(workspaceID, endpointID))
		mounted = m
		return p, err
	})
	// The event names the image the System boots: the first CD or DVD
	// slot holding media (A10; T9.9b review L5).
	if len(mounted) > 0 {
		ev.Details["slot"] = mounted[0].ID
		describeSlot(&ev, mounted[0])
	}
	if err != nil {
		return s.finish(ctx, ev, reached, err)
	}
	ev.Result = "success"
	return s.record(ctx, ev, "", nil)
}

// describeSlot adds a slot's image, by name and token ID or by host.
func describeSlot(ev *audit.Event, s MediaSlot) {
	switch {
	case s.TokenID != "":
		ev.Details["token_id"] = s.TokenID
		if s.Image != "" {
			ev.Details["image"] = s.Image
		}
	case s.Host != "":
		ev.Details["url_host"] = s.Host
	}
}

// mediaEvent starts a media attempt's event with the values that are
// valid.
func (s *Service) mediaEvent(action, actorID, workspaceID, hostID, endpointID, system, slot string) audit.Event {
	ev := audit.Event{UserID: actorID, WorkspaceID: workspaceID, Target: "endpoint:", Action: action,
		Result: "failure", Details: map[string]any{}}
	if validID(endpointID) {
		ev.Target += endpointID
	}
	if validID(hostID) {
		ev.Details["host"] = hostID
	}
	if ValidSystemID(system) {
		ev.Details["system"] = system
	}
	if ValidSystemID(slot) {
		ev.Details["slot"] = slot
	}
	return ev
}

// mediaAuthz checks power on the host and the IDs, recording a refusal. A
// host the member may not see is not_found, as a missing one (T10.1b2b).
func (s *Service) mediaAuthz(ctx context.Context, ev *audit.Event, workspaceID, hostID string) error {
	if s.media == nil {
		return s.refuse(ctx, *ev, "not_offered", ErrMediaNotOffered)
	}
	if err := rbac.CheckHost(ctx, s.authz, ev.UserID, rbac.PermPower, workspaceID, hostID); err != nil {
		switch {
		case errors.Is(err, rbac.ErrNotVisible):
			return s.refuse(ctx, *ev, "not_found", ErrNotFound)
		case errors.Is(err, rbac.ErrForbidden):
			return s.refuse(ctx, *ev, "forbidden", err)
		case errors.Is(err, rbac.ErrNotMember):
			ev.WorkspaceID = ""
			if validID(workspaceID) {
				ev.Details["requested_workspace"] = workspaceID
			}
			return s.refuse(ctx, *ev, "not_member", err)
		}
		return s.record(ctx, *ev, "error", err)
	}
	if ev.Target == "endpoint:" || ev.Details["host"] == nil {
		return s.refuse(ctx, *ev, "not_found", ErrNotFound)
	}
	if err := s.actionsOn(ctx, workspaceID, hostID); err != nil {
		return s.refuseActions(ctx, *ev, err)
	}
	return nil
}

// mediaRun takes the endpoint's slot and runs fn under its own bound,
// detached from the request, and reports whether fn ran: a POST cut short could leave the BMC acting
// while the user sees an error. The slot is freed also on a panic, which
// is returned as an error so the attempt is still audited.
func (s *Service) mediaRun(ctx context.Context, ev *audit.Event, actorID, workspaceID, hostID, endpointID string,
	fn func(context.Context, Target) (string, error),
) (reached bool, err error) {
	id := entryID{ws: workspaceID, host: hostID, ep: endpointID}
	if s.c.authHeld(id) {
		// The host's credential already failed: another action would send
		// it again and could lock the BMC account (T49).
		return false, ErrAuth
	}
	if !s.begin() {
		return false, ErrClosing
	}
	defer s.wg.Done()
	if err := s.lim.take("media\x00"+actorID, mediaUserMax, id, s.c.now()); err != nil {
		return false, err
	}
	reached = true
	var profile string
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("the Redfish reader panicked")
		}
		if profile != "" {
			ev.Details["profile"] = profile
		}
		s.lim.done(id, mayHavePosted(err))
	}()
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mediaTimeout)
	defer cancel()
	profile, err = fn(rctx, s.target(id))
	if errors.Is(err, ErrNotBMC) {
		err = ErrNotFound
	}
	if errors.Is(err, ErrAuth) {
		s.c.authFailed(id)
	}
	return true, err
}

// finish records a failed attempt: through the refusal gate when it was
// refused before the reader ran (busy, rate limited, closing, held), so
// refusals cannot flood the log, and always otherwise.
func (s *Service) finish(ctx context.Context, ev audit.Event, reached bool, err error) error {
	if !reached {
		return s.refuse(ctx, ev, mediaReason(err), err)
	}
	return s.record(ctx, ev, mediaReason(err), err)
}

// mediaReason maps a media error to the event's constant reason.
func mediaReason(err error) string {
	switch {
	case errors.Is(err, ErrBusy):
		return "busy"
	case errors.Is(err, ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, ErrNoImage):
		return "no_image"
	case errors.Is(err, ErrInvalidMedia):
		return "invalid"
	case errors.Is(err, ErrMediaAddress):
		return "address"
	case errors.Is(err, ErrMediaTooMany):
		return "too_many"
	case errors.Is(err, ErrMediaNotOffered):
		return "not_offered"
	case errors.Is(err, ErrMediaInserted):
		return "inserted"
	case errors.Is(err, ErrMediaRefused):
		return "refused"
	}
	return powerReason(err)
}
