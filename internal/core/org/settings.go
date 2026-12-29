package org

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// Settings are the inheritable settings of a folder, and a host's
// overrides of them. A nil field is absent and inherits; an empty
// DefaultTags list is set and means "no tags".
type Settings struct {
	Environment          *string   `json:"environment,omitempty"`
	SSHCredentialProfile *string   `json:"ssh_credential_profile,omitempty"`
	BMCCredentialProfile *string   `json:"bmc_credential_profile,omitempty"`
	JumpHost             *string   `json:"jump_host,omitempty"`
	SSHUser              *string   `json:"ssh_user,omitempty"`
	SSHPort              *int      `json:"ssh_port,omitempty"`
	DefaultTags          *[]string `json:"default_tags,omitempty"`
	// TerminalFontSize is the terminal's font size in CSS pixels (U1).
	TerminalFontSize *int `json:"terminal_font_size,omitempty"`
	// HostStats turns on the host statistics bar (T9.1): the fixed,
	// read-only statistics command runs over open terminals. Off when no
	// level sets it, because a forced command on the host would run
	// instead on every poll (T9.1 Decision 9, T70).
	HostStats *bool `json:"host_stats,omitempty"`
	// ShellPrompt turns the Lumarack prompt on or off for SSH terminals
	// (R0.12, T134). Unset leaves it to the user's own default, which never
	// applies to prod.
	ShellPrompt *bool `json:"shell_prompt,omitempty"`
	// BMCActions turns BMC power actions and virtual media on or off
	// (R0.19, T219). Off when no level sets it. Only an admin changes it.
	BMCActions *bool `json:"bmc_actions,omitempty"`
}

// Bounds on settings.
const (
	// MaxSettingsBytes is the largest settings document accepted or read.
	MaxSettingsBytes = 8 << 10
	// MaxDefaultTags is how many default tags one level may set.
	MaxDefaultTags = 32
	maxTagValueLen = 128
	// MinTerminalFontSize and MaxTerminalFontSize bound terminal_font_size.
	MinTerminalFontSize = 8
	MaxTerminalFontSize = 32
)

// Environments are the environment values, matching the design tokens.
var Environments = []string{"prod", "staging", "lab"}

var (
	// sshUserPattern is the username pattern of user accounts, without a
	// leading "-" so that it can never read as a command-line option.
	sshUserPattern = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$`)
	tagKeyPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	// idPattern accepts the IDs the service creates (UUIDv7, lower-case).
	idPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Errors for refused settings. They wrap the setting's key, never its
// value.
var (
	ErrInvalidSettings = errors.New("settings are not valid")
	ErrUnknownRef      = errors.New("referenced credential profile or jump host is not in this workspace or is of the wrong kind")
)

// SettingError is a refused setting: Err is ErrInvalidSettings or
// ErrUnknownRef, Key the setting's key.
type SettingError struct {
	Key string
	Err error
}

func (e *SettingError) Error() string { return e.Err.Error() + ": " + e.Key }
func (e *SettingError) Unwrap() error { return e.Err }

// ErrCorruptSettings means stored settings do not pass validation. The
// service never writes such settings.
var ErrCorruptSettings = errors.New("stored settings are corrupt")

// ActionFolderSettings is the audit action for changing folder settings.
const ActionFolderSettings = "folder.settings"

// ParseSettings decodes a settings document strictly (see DecodeSettings)
// and validates every present value.
func ParseSettings(data []byte) (Settings, error) {
	st, err := DecodeSettings(data)
	if err != nil {
		return Settings{}, err
	}
	if err := st.Validate(); err != nil {
		return Settings{}, err
	}
	return st, nil
}

// DecodeSettings decodes a settings document strictly: at most
// MaxSettingsBytes, exactly one JSON object, no unknown keys. It does not
// validate values; SetFolderSettings does, and audits a refusal.
func DecodeSettings(data []byte) (Settings, error) {
	var st Settings
	if len(data) > MaxSettingsBytes {
		return Settings{}, fmt.Errorf("%w: larger than %d bytes", ErrInvalidSettings, MaxSettingsBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return Settings{}, fmt.Errorf("%w: not a settings object", ErrInvalidSettings)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Settings{}, fmt.Errorf("%w: not a single object", ErrInvalidSettings)
	}
	return st, nil
}

// Validate checks the format and bounds of every present setting. It does
// not check that referenced IDs exist.
func (st Settings) Validate() error {
	bad := func(key string) error { return &SettingError{Key: key, Err: ErrInvalidSettings} }
	if st.Environment != nil && !slices.Contains(Environments, *st.Environment) {
		return bad("environment")
	}
	for key, v := range map[string]*string{"ssh_credential_profile": st.SSHCredentialProfile,
		"bmc_credential_profile": st.BMCCredentialProfile, "jump_host": st.JumpHost} {
		if v != nil && !idPattern.MatchString(*v) {
			return bad(key)
		}
	}
	if st.SSHUser != nil && !sshUserPattern.MatchString(*st.SSHUser) {
		return bad("ssh_user")
	}
	if st.SSHPort != nil && (*st.SSHPort < 1 || *st.SSHPort > 65535) {
		return bad("ssh_port")
	}
	if st.TerminalFontSize != nil && (*st.TerminalFontSize < MinTerminalFontSize || *st.TerminalFontSize > MaxTerminalFontSize) {
		return bad("terminal_font_size")
	}
	if st.DefaultTags != nil {
		tags := *st.DefaultTags
		if len(tags) > MaxDefaultTags {
			return bad("default_tags")
		}
		seen := map[string]bool{}
		for _, t := range tags {
			if !ValidTag(t) || seen[t] {
				return bad("default_tags")
			}
			seen[t] = true
		}
	}
	return nil
}

// ValidTag checks a "key:value" tag: a key of 1 to 64 letters, digits, ".",
// "_" or "-", and a value of 1 to 128 bytes of text without control or
// format characters and without surrounding space.
func ValidTag(t string) bool {
	key, value, ok := strings.Cut(t, ":")
	if !ok || !tagKeyPattern.MatchString(key) || value == "" || len(value) > maxTagValueLen ||
		!utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// SourceKind says which level a resolved setting comes from.
type SourceKind string

// Sources of a resolved setting.
const (
	SourceDefault SourceKind = "default"
	SourceFolder  SourceKind = "folder"
	SourceHost    SourceKind = "host"
	// SourceWorkspace is only a source of BMCActions.
	SourceWorkspace SourceKind = "workspace"
)

// Source is where a resolved setting comes from. For SourceFolder,
// FolderID is the folder that sets it and Path its names from the top
// level down; the names are kept apart, since a name may contain "/".
type Source struct {
	Kind     SourceKind
	FolderID string
	Path     []string
}

// Resolved is one resolved setting. Value is nil when no level sets it;
// its source is then SourceDefault.
type Resolved[T any] struct {
	Value  *T
	Source Source
}

// ResolvedSettings holds every setting after inheritance.
type ResolvedSettings struct {
	Environment          Resolved[string]
	SSHCredentialProfile Resolved[string]
	BMCCredentialProfile Resolved[string]
	JumpHost             Resolved[string]
	SSHUser              Resolved[string]
	SSHPort              Resolved[int]
	DefaultTags          Resolved[[]string]
	TerminalFontSize     Resolved[int]
	HostStats            Resolved[bool]
	ShellPrompt          Resolved[bool]
	BMCActions           Resolved[bool]
}

func pick[T any](dst *Resolved[T], v *T, src Source) {
	if dst.Value == nil && v != nil {
		dst.Value, dst.Source = v, src
	}
}

// apply fills every setting still unset from st.
func (r *ResolvedSettings) apply(st Settings, src Source) {
	pick(&r.Environment, st.Environment, src)
	pick(&r.SSHCredentialProfile, st.SSHCredentialProfile, src)
	pick(&r.BMCCredentialProfile, st.BMCCredentialProfile, src)
	pick(&r.JumpHost, st.JumpHost, src)
	pick(&r.SSHUser, st.SSHUser, src)
	pick(&r.SSHPort, st.SSHPort, src)
	pick(&r.DefaultTags, st.DefaultTags, src)
	pick(&r.TerminalFontSize, st.TerminalFontSize, src)
	pick(&r.HostStats, st.HostStats, src)
	pick(&r.ShellPrompt, st.ShellPrompt, src)
	pick(&r.BMCActions, st.BMCActions, src)
}

// SetFolderSettings replaces a folder's own settings. Referenced
// credential profiles and the jump host must exist in the same workspace.
// Changing or clearing a profile needs manage_credentials (T45).
// The audit event names the changed keys, with values only for IDs and the
// environment.
func (s *Service) SetFolderSettings(ctx context.Context, actorID, workspaceID, folderID string, st Settings) error {
	ev := newEvent(ActionFolderSettings, actorID, workspaceID, "folder:"+auditID(folderID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, folderID, ErrNotFound); err != nil {
			return err
		}
		return setFolderSettings(ctx, tx, s.authz, actorID, workspaceID, folderID, st, ev.Details)
	})
}

// SetFolderSettingsTx is SetFolderSettings inside tx (T6.1b): the same
// checks, and its event appended through log in tx with details added. A
// refusal is returned, not audited.
func SetFolderSettingsTx(ctx context.Context, tx *sql.Tx, log *audit.Log, authz Authorizer, actorID, workspaceID,
	folderID string, st Settings, details map[string]any) error {
	ev := newEvent(ActionFolderSettings, actorID, workspaceID, "folder:"+auditID(folderID))
	maps.Copy(ev.Details, details)
	if err := setFolderSettings(ctx, tx, authz, actorID, workspaceID, folderID, st, ev.Details); err != nil {
		return err
	}
	return log.AppendTx(ctx, tx, ev)
}

// WithLogin returns st naming the SSH or BMC profile profileID ("" for
// none) as its own. For SSH it also settles the user name: ssh_user, set
// here or above, would replace the profile's, so a differing one is
// overridden with username. inherited is what the levels above resolve.
func (st Settings) WithLogin(kind, profileID, username string, inherited ResolvedSettings) (Settings, error) {
	var p *string
	if profileID != "" {
		p = &profileID
	}
	switch kind {
	case ProfileKindSSH:
		st.SSHCredentialProfile, st.SSHUser = p, nil
		if above := inherited.SSHUser.Value; p != nil && above != nil && *above != "" && *above != username {
			st.SSHUser = &username
		}
	case ProfileKindBMC:
		st.BMCCredentialProfile = p
	default:
		return Settings{}, &SettingError{Key: "kind", Err: ErrInvalidSettings}
	}
	return st, nil
}

// SetFolderLoginTx makes profileID the folder's own profile of kind, inside
// tx, leaving its other settings as they are. The checks and the event are
// SetFolderSettingsTx's; the caller checked edit on the folder.
func SetFolderLoginTx(ctx context.Context, tx *sql.Tx, log *audit.Log, authz Authorizer, actorID, workspaceID,
	folderID, kind, profileID, username string) error {
	st, err := folderSettings(ctx, tx, workspaceID, folderID)
	if err != nil {
		return err
	}
	f, err := folder(ctx, tx, workspaceID, folderID)
	if err != nil {
		return err
	}
	above, err := ResolveIn(ctx, tx, workspaceID, f.ParentID, Settings{})
	if err != nil {
		return err
	}
	if st, err = st.WithLogin(kind, profileID, username, above); err != nil {
		return err
	}
	// A jump host the caller may not view is not one they name.
	if st.JumpHost != nil {
		probe := st
		probe.JumpHost = nil
		KeepHiddenJumpHost(ctx, authz, actorID, workspaceID, st, &probe)
		if probe.JumpHost != nil {
			st.JumpHost = nil
		}
	}
	return SetFolderSettingsTx(ctx, tx, log, authz, actorID, workspaceID, folderID, st, nil)
}

func setFolderSettings(ctx context.Context, tx *sql.Tx, authz Authorizer, actorID, workspaceID, folderID string,
	st Settings, details map[string]any) error {
	if err := st.Validate(); err != nil {
		return err
	}
	old, err := folderSettings(ctx, tx, workspaceID, folderID)
	// Corrupt stored settings may be replaced, so they can be repaired
	// through the audited API; every key counts as changed.
	corrupt := errors.Is(err, ErrCorruptSettings)
	if err != nil && !corrupt {
		return err
	}
	named := st.JumpHost
	KeepHiddenJumpHost(ctx, authz, actorID, workspaceID, old, &st)
	changed, err := SettingsChangeDetails(old, corrupt, st, details)
	if err != nil {
		return err
	}
	// Before CheckRefs, so that a refused user learns nothing about the
	// IDs they named (T45).
	if err := AuthorizeAssignment(ctx, authz, actorID, workspaceID, ProfileKeys(changed), details); err != nil {
		return err
	}
	// Before CheckRefs too: a hidden jump host answers as a missing one
	// (T10.1 review H1).
	if err := AuthorizeNamedJumpHost(ctx, authz, actorID, workspaceID, named, changed, func() (string, error) {
		return InheritedJumpHost(ctx, tx, workspaceID, folderID, true)
	}); err != nil {
		return err
	}
	if err := CheckRefs(ctx, tx, workspaceID, st); err != nil {
		return err
	}
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("encoding settings: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE folders SET settings = ? WHERE workspace_id = ? AND id = ?`,
		string(data), workspaceID, folderID); err != nil {
		return fmt.Errorf("writing settings: %w", err)
	}
	return nil
}

// Querier reads through a *sql.DB or, inside a write, a *sql.Tx.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Credential profile kinds. The credential package defines its kinds from
// these, so that the settings that reference profiles check the same
// values.
const (
	ProfileKindSSH = "ssh"
	ProfileKindBMC = "bmc"
	// ProfileKindVNC is assigned to a VNC endpoint, never through settings.
	ProfileKindVNC = "vnc"
)

// ValidSSHUser reports whether u is a valid SSH username: the username
// pattern of user accounts, without a leading "-".
func ValidSSHUser(u string) bool { return sshUserPattern.MatchString(u) }

// CheckRefs refuses credential profile and jump host IDs that are not in
// the workspace (T12, T34), and profiles of the wrong kind: an SSH profile
// as ssh_credential_profile, a BMC profile as bmc_credential_profile.
// Writers of host overrides call it in their own transaction.
func CheckRefs(ctx context.Context, tx Querier, workspaceID string, st Settings) error {
	refs := []struct {
		key, query string
		id         *string
		kind       string // "" for any row
	}{
		{"ssh_credential_profile", `SELECT kind FROM credential_profiles WHERE workspace_id = ? AND id = ?`,
			st.SSHCredentialProfile, ProfileKindSSH},
		{"bmc_credential_profile", `SELECT kind FROM credential_profiles WHERE workspace_id = ? AND id = ?`,
			st.BMCCredentialProfile, ProfileKindBMC},
		{"jump_host", `SELECT '' FROM hosts WHERE workspace_id = ? AND id = ?`, st.JumpHost, ""},
	}
	for _, ref := range refs {
		if ref.id == nil {
			continue
		}
		var kind string
		err := tx.QueryRowContext(ctx, ref.query, workspaceID, *ref.id).Scan(&kind)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && kind != ref.kind) {
			return &SettingError{Key: ref.key, Err: ErrUnknownRef}
		}
		if err != nil {
			return fmt.Errorf("checking %s: %w", ref.key, err)
		}
	}
	return nil
}

// SettingsChangeDetails records in details which keys change from old to
// st ("changed"), with values only for IDs and the environment. corrupt
// means old could not be read: every key counts as changed and
// "previous" is "corrupt". It returns the changed keys.
func SettingsChangeDetails(old Settings, corrupt bool, st Settings, details map[string]any) ([]string, error) {
	changed := []string{"*"}
	if corrupt {
		details["previous"] = "corrupt"
	} else {
		var err error
		if changed, err = changedKeys(old, st); err != nil {
			return nil, err
		}
	}
	details["changed"] = changed
	for key, v := range map[string]*string{"environment": st.Environment, "ssh_credential_profile": st.SSHCredentialProfile,
		"bmc_credential_profile": st.BMCCredentialProfile, "jump_host": st.JumpHost} {
		if v != nil && (corrupt || slices.Contains(changed, key)) {
			details[key] = *v
		}
	}
	return changed, nil
}

// changedKeys lists the keys whose value differs between old and st, in
// key order.
func changedKeys(old, st Settings) ([]string, error) {
	a, err := settingsMap(old)
	if err != nil {
		return nil, err
	}
	b, err := settingsMap(st)
	if err != nil {
		return nil, err
	}
	changed := []string{}
	for key := range a {
		if _, ok := b[key]; !ok {
			changed = append(changed, key)
		}
	}
	for key, v := range b {
		if !bytes.Equal(a[key], v) {
			changed = append(changed, key)
		}
	}
	slices.Sort(changed)
	return changed, nil
}

func settingsMap(st Settings) (map[string]json.RawMessage, error) {
	data, err := json.Marshal(st)
	if err != nil {
		return nil, fmt.Errorf("encoding settings: %w", err)
	}
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("encoding settings: %w", err)
	}
	return m, nil
}

func folderSettings(ctx context.Context, q queryRower, workspaceID, folderID string) (Settings, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT settings FROM folders WHERE workspace_id = ? AND id = ?`,
		workspaceID, folderID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Settings{}, ErrNotFound
	}
	if err != nil {
		return Settings{}, fmt.Errorf("reading settings: %w", err)
	}
	return storedSettings(raw)
}

// storedSettings re-validates settings read from the database.
func storedSettings(raw string) (Settings, error) {
	st, err := ParseSettings([]byte(raw))
	if err != nil {
		// %v, not %w: corrupt settings are a server fault, not a refusal.
		return Settings{}, fmt.Errorf("%w: %v", ErrCorruptSettings, err) //nolint:errorlint // see above
	}
	return st, nil
}

// FolderSettings returns a folder's own settings and its resolved
// settings, read in one statement.
func (s *Service) FolderSettings(ctx context.Context, workspaceID, folderID string) (Settings, ResolvedSettings, error) {
	chain, err := ancestorChain(ctx, s.db, workspaceID, folderID)
	if err != nil {
		return Settings{}, ResolvedSettings{}, err
	}
	r, err := resolve(chain, Settings{})
	if err == nil {
		r, err = r.withWorkspace(ctx, s.db, workspaceID)
	}
	if err != nil {
		return Settings{}, ResolvedSettings{}, err
	}
	own, _ := storedSettings(chain[0].settings) // validated by resolve
	return own, r, nil
}

// Resolve resolves the settings of a host in folderID (empty for a host
// outside any folder) with the host's overrides: the host's overrides win,
// then the nearest folder that sets a setting, up to the top level. The
// folder walk filters on workspaceID and has the bounds of the tree.
func (s *Service) Resolve(ctx context.Context, workspaceID, folderID string, overrides Settings) (ResolvedSettings, error) {
	return ResolveIn(ctx, s.db, workspaceID, folderID, overrides)
}

// ResolveIn is Resolve read through q, so that a write can resolve inside
// its own transaction.
func ResolveIn(ctx context.Context, q Querier, workspaceID, folderID string, overrides Settings) (ResolvedSettings, error) {
	if err := overrides.Validate(); err != nil {
		return ResolvedSettings{}, err
	}
	var chain []node
	if folderID != "" {
		var err error
		if chain, err = ancestorChain(ctx, q, workspaceID, folderID); err != nil {
			return ResolvedSettings{}, err
		}
	}
	r, err := resolve(chain, overrides)
	if err != nil {
		return ResolvedSettings{}, err
	}
	return r.withWorkspace(ctx, q, workspaceID)
}

// InheritedChanges compares the resolved settings of a folder or host
// before and after a move. It returns the keys whose value changed, in key
// order, and the new values of the changed keys that hold IDs or the
// environment ("" when no level sets them any more); other values are left
// out of audit events.
func InheritedChanges(before, after ResolvedSettings) ([]string, map[string]string) {
	a, b := before.values(), after.values()
	changed := []string{}
	values := map[string]string{}
	for key, v := range b {
		if reflect.DeepEqual(a[key], v) {
			continue
		}
		changed = append(changed, key)
		if s, ok := v.(*string); ok && key != "ssh_user" {
			values[key] = ""
			if s != nil {
				values[key] = *s
			}
		}
	}
	slices.Sort(changed)
	return changed, values
}

// InheritedChangesDetails resolves folderID with overrides after a move
// and records in details what changed against before, which was resolved
// before the move with error beforeErr. Corrupt stored settings on either
// side record "inherited_changed": "unknown" instead of refusing the move.
// It returns what the move changes that needs a permission of its own.
func InheritedChangesDetails(ctx context.Context, q Querier, workspaceID, folderID string, overrides Settings,
	before ResolvedSettings, beforeErr error, details map[string]any) (MoveChanges, error) {
	after, err := ResolveIn(ctx, q, workspaceID, folderID, overrides)
	if err != nil && !errors.Is(err, ErrCorruptSettings) {
		return MoveChanges{}, err
	}
	var mc MoveChanges
	switch {
	case err != nil:
		// Corrupt after the move: no connection resolves a jump host
		// through these settings until they are repaired.
		details["inherited_changed"] = "unknown"
		mc.ProfileKeys = ProfileKeys([]string{"*"})
	case beforeErr != nil:
		details["inherited_changed"] = "unknown"
		mc.ProfileKeys = ProfileKeys([]string{"*"})
		mc.JumpHost = valueOf(after.JumpHost)
	default:
		changed, values := InheritedChanges(before, after)
		details["inherited_changed"], details["inherited"] = changed, values
		mc.ProfileKeys = ProfileKeys(changed)
		if slices.Contains(changed, "jump_host") {
			mc.JumpHost = valueOf(after.JumpHost)
		}
	}
	return mc, nil
}

// MoveChanges is what a move changes in the resolved settings that needs a
// permission of its own: ProfileKeys are the profile settings that changed
// (see ProfileKeys; an unknown change counts as changing both), JumpHost
// the jump host resolved after the move when it changed or the change is
// unknown, "" when it did not change or none is resolved any more.
type MoveChanges struct {
	ProfileKeys []string
	JumpHost    string
}

func valueOf(r Resolved[string]) string {
	if r.Value == nil {
		return ""
	}
	return *r.Value
}

// values maps each setting's key to its resolved value pointer.
func (r ResolvedSettings) values() map[string]any {
	return map[string]any{
		"environment": r.Environment.Value, "ssh_credential_profile": r.SSHCredentialProfile.Value,
		"bmc_credential_profile": r.BMCCredentialProfile.Value, "jump_host": r.JumpHost.Value,
		"ssh_user": r.SSHUser.Value, "ssh_port": r.SSHPort.Value, "default_tags": r.DefaultTags.Value,
		"terminal_font_size": r.TerminalFontSize.Value, "host_stats": r.HostStats.Value,
		"shell_prompt": r.ShellPrompt.Value,
		// Unset and off are the same, so a move between them changes nothing.
		"bmc_actions": r.BMCActionsOn(),
	}
}

// resolve applies overrides, then chain (nearest folder first).
func resolve(chain []node, overrides Settings) (ResolvedSettings, error) {
	var r ResolvedSettings
	r.apply(overrides, Source{Kind: SourceHost})
	for i, n := range chain {
		st, err := storedSettings(n.settings)
		if err != nil {
			return ResolvedSettings{}, err
		}
		path := make([]string, 0, len(chain)-i)
		for j := len(chain) - 1; j >= i; j-- {
			path = append(path, chain[j].Name)
		}
		r.apply(st, Source{Kind: SourceFolder, FolderID: n.ID, Path: path})
	}
	def := Source{Kind: SourceDefault}
	setDefault(&r.Environment, def)
	setDefault(&r.SSHCredentialProfile, def)
	setDefault(&r.BMCCredentialProfile, def)
	setDefault(&r.JumpHost, def)
	setDefault(&r.SSHUser, def)
	setDefault(&r.SSHPort, def)
	setDefault(&r.DefaultTags, def)
	setDefault(&r.TerminalFontSize, def)
	setDefault(&r.HostStats, def)
	setDefault(&r.ShellPrompt, def)
	setDefault(&r.BMCActions, def)
	return r, nil
}

func setDefault[T any](r *Resolved[T], def Source) {
	if r.Value == nil {
		r.Source = def
	}
}
