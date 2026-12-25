package redfish

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
)

// Virtual media bounds (T9.9 Decision 5, T30).
const (
	// maxMediaSlots bounds the VirtualMedia members read.
	maxMediaSlots = 8
	// maxManagers bounds the ManagedBy links tried.
	maxManagers = 2
	// maxImageRef bounds the BMC's Image value handed to the matcher.
	maxImageRef = 4 << 10
	// managersPath is where a System's ManagedBy links must point.
	managersPath = rootPath + "/Managers"
	// bootTarget is the one-time boot override target Lumarack sets.
	bootTarget = "Cd"
)

var _ rf.MediaReader = (*Reader)(nil)

// actionTarget is a Redfish action's target.
type actionTarget struct {
	Target string `json:"target"`
}

// virtualMedia is one VirtualMedia resource. Image is read only to match
// it against the token store, and never kept (T9.9 M6).
type virtualMedia struct {
	MediaTypes []string `json:"MediaTypes"`
	Inserted   *bool    `json:"Inserted"`
	Image      *string  `json:"Image"`
	Actions    struct {
		Insert *actionTarget `json:"#VirtualMedia.InsertMedia"`
		Eject  *actionTarget `json:"#VirtualMedia.EjectMedia"`
	} `json:"Actions"`
}

// mediaSystem is what the media actions read of a System.
type mediaSystem struct {
	VirtualMedia *link `json:"VirtualMedia"`
	Links        struct {
		ManagedBy []json.RawMessage `json:"ManagedBy"`
	} `json:"Links"`
	Boot *struct {
		Allowed []string `json:"BootSourceOverrideTarget@Redfish.AllowableValues"`
	} `json:"Boot"`
}

// manager is what the media actions read of a Manager.
type manager struct {
	VirtualMedia *link `json:"VirtualMedia"`
}

// mediaConn opens a connection as actorID, as Reset does: over the
// actor's own pinned client and credential, so connect, the seal and the
// pin are checked (T14, G7). The caller calls done.
func (r *Reader) mediaConn(ctx context.Context, actorID string, t rf.Target) (cn *conn, profile string, done func(), err error) {
	base, profile, err := r.endpoint(ctx, t)
	if err != nil {
		return nil, "", nil, err
	}
	ready, err := r.pins.Ready(ctx, actorID, t.WorkspaceID, t.HostID, t.EndpointID)
	if err != nil {
		return nil, profile, nil, mapErr(err)
	}
	c, err := r.pins.Client(ctx, actorID, t.WorkspaceID, t.HostID, t.EndpointID, r.bound(ready.Fingerprint))
	if err != nil {
		return nil, profile, nil, mapErr(err)
	}
	cred, err := r.creds.UseForHost(ctx, actorID, t.WorkspaceID, t.HostID, profile, credential.KindBMC, bmcAddress(base, ready.Fingerprint, t.EndpointID))
	if err := password(&cred, err); err != nil {
		c.CloseIdleConnections()
		return nil, profile, nil, err
	}
	cn = &conn{c: c, base: base, cred: &cred, left: maxRequests, timeout: r.request}
	return cn, profile, func() { cred.Clear(); c.CloseIdleConnections() }, nil
}

// MediaSlots reads the virtual media slots of system that offer CD, DVD
// or USBStick, as actorID. A slot's Image is matched against the token
// store and never returned: a Lumarack image shows as its name and token
// ID, anything else as its URL's host.
func (r *Reader) MediaSlots(ctx context.Context, actorID string, t rf.Target, system string, match rf.TokenMatch) (string, []rf.MediaSlot, error) {
	if !ValidSystemID(system) {
		return "", nil, rf.ErrInvalidMedia
	}
	ctx, cancel := context.WithTimeout(ctx, r.media)
	defer cancel()
	cn, profile, done, err := r.mediaConn(ctx, actorID, t)
	if err != nil {
		return profile, nil, err
	}
	defer done()
	_, _, colPath, err := cn.mediaCollection(ctx, system)
	if err != nil {
		return profile, nil, err
	}
	var col collection
	if err := cn.get(ctx, colPath, &col); err != nil {
		return profile, nil, mediaReadErr(err)
	}
	var dropped, skipped int
	out := []rf.MediaSlot{}
	for _, p := range members(colPath, col, maxMediaSlots, &dropped, &skipped) {
		var vm virtualMedia
		if err := cn.get(ctx, p, &vm); err != nil {
			if fatal(err) {
				return profile, nil, err
			}
			continue
		}
		if s, ok := slot(p, vm, match); ok {
			out = append(out, s)
		}
	}
	return profile, out, nil
}

// slot turns a VirtualMedia resource into a slot, if it offers a media
// type Lumarack mounts.
func slot(path string, vm virtualMedia, match rf.TokenMatch) (rf.MediaSlot, bool) {
	id := lastSegment(path)
	types := mediaTypes(vm.MediaTypes)
	if !ValidSystemID(id) || len(types) == 0 {
		return rf.MediaSlot{}, false
	}
	s := rf.MediaSlot{ID: id, MediaTypes: types, Inserted: vm.Inserted != nil && *vm.Inserted}
	if vm.Image != nil {
		s.TokenID, s.Image, s.Host = describe(*vm.Image, match)
	}
	return s, true
}

// mediaTypes returns those of rf.MediaTypes the BMC lists.
func mediaTypes(listed []string) []string {
	out := []string{}
	for _, t := range rf.MediaTypes {
		if slices.Contains(listed, t) {
			out = append(out, t)
		}
	}
	return out
}

// describe matches a BMC's Image against the token store: a Lumarack URL
// gives its token ID and image name; anything else only its host, checked
// as an endpoint address. The value itself is never returned.
func describe(raw string, match rf.TokenMatch) (tokenID, image, host string) {
	if raw == "" || len(raw) > maxImageRef {
		return "", "", ""
	}
	if match != nil {
		if id, name, ok := match(raw); ok {
			return id, name, ""
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", "", ""
	}
	h, err := inventory.CleanAddress(u.Hostname())
	if err != nil {
		return "", "", ""
	}
	return "", "", h
}

// mediaCollection finds system's path, the System and its VirtualMedia
// collection: the System's own link, or else a Manager's from the
// System's ManagedBy links, each confined under the resource it came from
// (T30, T9.9 Decision 5).
func (c *conn) mediaCollection(ctx context.Context, systemID string) (string, mediaSystem, string, error) {
	path, err := c.systemPath(ctx, systemID)
	if err != nil {
		return "", mediaSystem{}, "", err
	}
	var s mediaSystem
	if err := c.get(ctx, path, &s); err != nil {
		return "", mediaSystem{}, "", mediaReadErr(err)
	}
	if s.VirtualMedia != nil {
		if p, ok := confine(path, s.VirtualMedia.ID, 1); ok {
			return path, s, p, nil
		}
	}
	for i, raw := range s.Links.ManagedBy {
		if i >= maxManagers {
			break
		}
		var l link
		if json.Unmarshal(raw, &l) != nil {
			continue
		}
		mp, ok := confine(managersPath, l.ID, 1)
		if !ok {
			continue
		}
		var m manager
		if err := c.get(ctx, mp, &m); err != nil {
			if fatal(err) {
				return "", mediaSystem{}, "", err
			}
			continue
		}
		if m.VirtualMedia == nil {
			continue
		}
		if p, ok := confine(mp, m.VirtualMedia.ID, 1); ok {
			return path, s, p, nil
		}
	}
	return "", mediaSystem{}, "", rf.ErrMediaNotOffered
}

// systemPath finds the confined path of the System whose short ID is
// systemID.
func (c *conn) systemPath(ctx context.Context, systemID string) (string, error) {
	sysPath, _, err := c.root(ctx)
	if err != nil {
		return "", err
	}
	if sysPath == "" {
		return "", rf.ErrMediaNotOffered
	}
	var col collection
	if err := c.get(ctx, sysPath, &col); err != nil {
		return "", mediaReadErr(err)
	}
	var dropped, skipped int
	for _, p := range members(sysPath, col, maxMembers, &dropped, &skipped) {
		if lastSegment(p) == systemID {
			return p, nil
		}
	}
	return "", rf.ErrMediaNotOffered
}

// slotPath finds and reads the slot slotID of system's VirtualMedia
// collection.
func (c *conn) slotPath(ctx context.Context, systemID, slotID string) (string, virtualMedia, error) {
	_, _, colPath, err := c.mediaCollection(ctx, systemID)
	if err != nil {
		return "", virtualMedia{}, err
	}
	var col collection
	if err := c.get(ctx, colPath, &col); err != nil {
		return "", virtualMedia{}, mediaReadErr(err)
	}
	var dropped, skipped int
	for _, p := range members(colPath, col, maxMediaSlots, &dropped, &skipped) {
		if lastSegment(p) != slotID {
			continue
		}
		var vm virtualMedia
		if err := c.get(ctx, p, &vm); err != nil {
			return "", virtualMedia{}, mediaReadErr(err)
		}
		return p, vm, nil
	}
	return "", virtualMedia{}, rf.ErrMediaNotOffered
}

// InsertMedia mounts src read-only in slot of system, as actorID, after a
// fresh read of the slot: it must offer the image's media type (CD or DVD
// for an ISO, USBStick for a disk image), hold no media, and name an
// InsertMedia target under itself. src.URL is called only then, and its
// value goes only into the POST body, which is cleared after.
func (r *Reader) InsertMedia(ctx context.Context, actorID string, t rf.Target, system, slotID string, src rf.MediaSource) (string, error) {
	if !ValidSystemID(system) || !ValidSystemID(slotID) || src.URL == nil {
		return "", rf.ErrInvalidMedia
	}
	ctx, cancel := context.WithTimeout(ctx, r.media)
	defer cancel()
	cn, profile, done, err := r.mediaConn(ctx, actorID, t)
	if err != nil {
		return profile, err
	}
	defer done()
	path, vm, err := cn.slotPath(ctx, system, slotID)
	if err != nil {
		return profile, err
	}
	types := mediaTypes(vm.MediaTypes)
	ok := slices.Contains(types, rf.MediaUSBStick)
	if !src.USB {
		ok = slices.Contains(types, rf.MediaCD) || slices.Contains(types, rf.MediaDVD)
	}
	if !ok || vm.Actions.Insert == nil {
		return profile, rf.ErrMediaNotOffered
	}
	target, ok := confine(path+"/Actions", vm.Actions.Insert.Target, 0)
	if !ok {
		return profile, rf.ErrMediaNotOffered
	}
	if vm.Inserted != nil && *vm.Inserted {
		return profile, rf.ErrMediaInserted
	}
	u, err := src.URL(ctx)
	if err != nil {
		return profile, err
	}
	body, err := json.Marshal(struct {
		Image          string `json:"Image"`
		Inserted       bool   `json:"Inserted"`
		WriteProtected bool   `json:"WriteProtected"`
	}{u.Reveal(), true, true})
	if err != nil {
		return profile, rf.ErrInvalidMedia
	}
	defer clear(body)
	return profile, actionErr(cn.post(ctx, http.MethodPost, target, body))
}

// EjectMedia ejects slot of system, as actorID, after a fresh read of the
// slot, which it returns as read (its Image matched, never kept) whether
// or not the eject succeeds.
func (r *Reader) EjectMedia(ctx context.Context, actorID string, t rf.Target, system, slotID string, match rf.TokenMatch) (string, rf.MediaSlot, error) {
	if !ValidSystemID(system) || !ValidSystemID(slotID) {
		return "", rf.MediaSlot{}, rf.ErrInvalidMedia
	}
	ctx, cancel := context.WithTimeout(ctx, r.media)
	defer cancel()
	cn, profile, done, err := r.mediaConn(ctx, actorID, t)
	if err != nil {
		return profile, rf.MediaSlot{}, err
	}
	defer done()
	path, vm, err := cn.slotPath(ctx, system, slotID)
	if err != nil {
		return profile, rf.MediaSlot{}, err
	}
	before, ok := slot(path, vm, match)
	if !ok || vm.Actions.Eject == nil {
		return profile, before, rf.ErrMediaNotOffered
	}
	target, ok := confine(path+"/Actions", vm.Actions.Eject.Target, 0)
	if !ok {
		return profile, before, rf.ErrMediaNotOffered
	}
	return profile, before, actionErr(cn.post(ctx, http.MethodPost, target, []byte("{}")))
}

// BootOnce sets system's one-time boot override to Cd, as actorID, after
// a fresh read of the System: when it lists the override targets it
// allows, Cd must be one (T9.9 Decision 5). It first reads, best effort,
// the CD and DVD slots holding media, for the audit (A10).
func (r *Reader) BootOnce(ctx context.Context, actorID string, t rf.Target, system string, match rf.TokenMatch,
) (string, []rf.MediaSlot, error) {
	if !ValidSystemID(system) {
		return "", nil, rf.ErrInvalidMedia
	}
	ctx, cancel := context.WithTimeout(ctx, r.media)
	defer cancel()
	cn, profile, done, err := r.mediaConn(ctx, actorID, t)
	if err != nil {
		return profile, nil, err
	}
	defer done()
	mounted, err := cn.mounted(ctx, system, match)
	if err != nil {
		return profile, nil, err
	}
	path, err := cn.systemPath(ctx, system)
	if err != nil {
		return profile, mounted, err
	}
	var s mediaSystem
	if err := cn.get(ctx, path, &s); err != nil {
		return profile, mounted, mediaReadErr(err)
	}
	if s.Boot != nil && s.Boot.Allowed != nil && !slices.Contains(s.Boot.Allowed, bootTarget) {
		return profile, mounted, rf.ErrMediaNotOffered
	}
	body := []byte(`{"Boot":{"BootSourceOverrideTarget":"` + bootTarget + `","BootSourceOverrideEnabled":"Once"}}`)
	return profile, mounted, actionErr(cn.post(ctx, http.MethodPatch, path, body))
}

// mounted returns the CD and DVD slots of system that hold media. A
// missing or unreadable collection gives none; only errors that end the
// call (auth, pin, seal, time) are returned.
func (c *conn) mounted(ctx context.Context, system string, match rf.TokenMatch) ([]rf.MediaSlot, error) {
	_, _, colPath, err := c.mediaCollection(ctx, system)
	if err != nil {
		if fatal(err) && !errors.Is(err, rf.ErrMediaNotOffered) {
			return nil, err
		}
		return nil, nil
	}
	var col collection
	if err := c.get(ctx, colPath, &col); err != nil {
		if fatal(err) {
			return nil, err
		}
		return nil, nil
	}
	var out []rf.MediaSlot
	var dropped, skipped int
	for _, p := range members(colPath, col, maxMediaSlots, &dropped, &skipped) {
		var vm virtualMedia
		if err := c.get(ctx, p, &vm); err != nil {
			if fatal(err) {
				return nil, err
			}
			continue
		}
		s, ok := slot(p, vm, match)
		if ok && s.Inserted && (slices.Contains(s.MediaTypes, rf.MediaCD) || slices.Contains(s.MediaTypes, rf.MediaDVD)) {
			out = append(out, s)
		}
	}
	return out, nil
}

// post sends a write to a confined path.
func (c *conn) post(ctx context.Context, method, path string, body []byte) error {
	_, err := c.do(ctx, method, path, body)
	return err
}

// actionErr maps a failed write: the BMC's refusal is a constant error.
func actionErr(err error) error {
	if errors.Is(err, errNotFound) || errors.Is(err, rf.ErrBMC) || errors.Is(err, rf.ErrInvalid) {
		return rf.ErrMediaRefused
	}
	return err
}

// mediaReadErr maps a failed read before an action.
func mediaReadErr(err error) error {
	if errors.Is(err, errNotFound) {
		return rf.ErrMediaNotOffered
	}
	if errors.Is(err, errBudget) {
		return rf.ErrInvalid
	}
	return err
}
