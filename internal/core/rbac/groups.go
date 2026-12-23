package rbac

// Rights from groups of the directory or a single sign-on provider (R0.13,
// T171, T172). They are kept apart from what was given by hand, and the
// views of migration 0035 join both: a user has what either gives.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/id"
)

// RoleInstanceAdmin is the right of a mapping that makes a group's members
// instance admins. It is no workspace role: Role.Valid is false for it.
const RoleInstanceAdmin Role = "instance_admin"

// ProviderDirectory is the provider of the LDAP or Active Directory
// sign-in; every other one is a single sign-on provider.
const ProviderDirectory = "directory"

// Bounds on mappings.
const (
	MaxMappings    = 500
	maxGroupKey    = 255
	maxGroupName   = 255
	maxGroupKeys   = 5000
	maxIssuer      = 512
	groupRightsAge = time.Hour
)

// Audit actions for group mappings and what they give.
const (
	ActionMappingCreate = "group_mapping.create"
	ActionMappingDelete = "group_mapping.delete"
	ActionGroupGrant    = "group_right.grant"
	ActionGroupRevoke   = "group_right.revoke"
)

// Errors of the group mappings.
var (
	ErrInvalidMapping  = errors.New("the group mapping is not valid")
	ErrMappingExists   = errors.New("the group has a right there already")
	ErrTooManyMappings = errors.New("too many group mappings")
	// ErrNotLinked: the account is not, or no longer, the one the groups
	// were read for.
	ErrNotLinked = errors.New("the account is not linked to this identity")
)

// Mapping gives every member of a group one right.
type Mapping struct {
	ID       string
	Provider string
	// Issuer is the provider's when the mapping was made. Under another one
	// the mapping gives nothing: its groups are someone else's.
	Issuer string
	// GroupKey is the group's SID or entryUUID, or the exact claim value.
	GroupKey  string
	GroupName string
	// WorkspaceID is empty for RoleInstanceAdmin, FolderID for a right on
	// the whole workspace.
	WorkspaceID, FolderID string
	// Workspace and Folder are their names, set when read.
	Workspace, Folder string
	Role              Role
	Fleet             bool
	// Holders is how many users have the right now.
	Holders int
}

// GroupRight is a right a member has through a group.
type GroupRight struct {
	GroupName string
	FolderID  string
	Role      Role
	Fleet     bool
}

func groupText(v string, limit int) bool {
	return v != "" && len(v) <= limit && utf8.ValidString(v) && !strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) })
}

func (m Mapping) validate() error {
	ok := groupText(m.Provider, 32) && groupText(m.Issuer, maxIssuer) && groupText(m.GroupKey, maxGroupKey) && groupText(m.GroupName, maxGroupName) &&
		(!m.Fleet || m.Role == RoleOperator)
	switch m.Role {
	case RoleInstanceAdmin:
		ok = ok && m.WorkspaceID == "" && m.FolderID == ""
	case RoleAdmin:
		ok = ok && m.WorkspaceID != "" && m.FolderID == ""
	case RoleOperator, RoleViewer:
		ok = ok && m.WorkspaceID != ""
	default:
		ok = false
	}
	if !ok {
		return ErrInvalidMapping
	}
	return nil
}

func (m Mapping) event(action, actorID string) audit.Event {
	ev := audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(m.WorkspaceID), Target: "group_mapping:" + auditID(m.ID),
		Action: action, Result: "success", Details: map[string]any{"provider": auditValue(m.Provider, 32),
			"group": auditValue(m.GroupName, maxGroupName), "group_key": auditValue(m.GroupKey, maxGroupKey),
			"role": auditValue(string(m.Role), 32)}}
	if m.FolderID != "" {
		ev.Details["folder"] = auditID(m.FolderID)
	}
	if m.Fleet {
		ev.Details["fleet"] = true
	}
	return ev
}

// CreateMapping stores m on behalf of actorID, an instance admin the caller
// has authorized. Members get the right the next time their groups are read.
func (s *Service) CreateMapping(ctx context.Context, actorID string, m Mapping) (Mapping, error) {
	m.ID, m.Holders = id.New(), 0
	ev := m.event(ActionMappingCreate, actorID)
	if err := m.validate(); err != nil {
		return Mapping{}, s.auditFailure(ctx, ev, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Mapping{}, s.auditFailure(ctx, ev, fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	fail := func(err error) (Mapping, error) {
		_ = tx.Rollback()
		return Mapping{}, s.auditFailure(ctx, ev, err)
	}
	var workspaces, folders, same, all int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM workspaces WHERE id = ?1),
		(SELECT count(*) FROM folders WHERE workspace_id = ?1 AND id = ?2),
		(SELECT count(*) FROM group_mappings WHERE provider = ?3 AND group_key = ?4 AND issuer = ?5
			AND ifnull(workspace_id, '') = ?1 AND ifnull(folder_id, '') = ?2),
		(SELECT count(*) FROM group_mappings)`, m.WorkspaceID, m.FolderID, m.Provider, m.GroupKey, m.Issuer).
		Scan(&workspaces, &folders, &same, &all); err != nil {
		return fail(fmt.Errorf("checking the mapping: %w", err))
	}
	switch {
	case m.WorkspaceID != "" && workspaces == 0:
		return fail(ErrNotFound)
	case m.FolderID != "" && folders == 0:
		return fail(ErrFolderNotFound)
	case same > 0:
		return fail(ErrMappingExists)
	case all >= MaxMappings:
		return fail(ErrTooManyMappings)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO group_mappings
		(id, provider, issuer, group_key, group_name, workspace_id, folder_id, role, fleet, created_at)
		VALUES (?, ?, ?, ?, ?, nullif(?, ''), nullif(?, ''), ?, ?, ?)`, m.ID, m.Provider, m.Issuer, m.GroupKey, m.GroupName,
		m.WorkspaceID, m.FolderID, string(m.Role), boolInt(m.Fleet), time.Now().UTC().Format(time.RFC3339)); err != nil {
		return fail(fmt.Errorf("storing the mapping: %w", err))
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return Mapping{}, err
	}
	if err := tx.Commit(); err != nil {
		return Mapping{}, s.auditFailure(ctx, ev, fmt.Errorf("storing the mapping: %w", err))
	}
	return m, nil
}

// DeleteMapping deletes a mapping; the right it gave ends at once.
func (s *Service) DeleteMapping(ctx context.Context, actorID, mappingID string) error {
	ev := Mapping{ID: mappingID}.event(ActionMappingDelete, actorID)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	list, err := mappings(ctx, tx, `WHERE g.id = ?`, mappingID)
	if err == nil && len(list) == 0 {
		err = ErrNotFound
	}
	var holders []string
	if err == nil {
		ev = list[0].event(ActionMappingDelete, actorID)
		ev.Details["holders"] = list[0].Holders
		holders, err = mappingHolders(ctx, tx, mappingID)
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, `DELETE FROM group_mappings WHERE id = ?`, mappingID)
	}
	if err != nil {
		_ = tx.Rollback()
		return s.auditFailure(ctx, ev, err)
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	// The log must say who lost the right (G4).
	for _, user := range holders {
		lost := list[0].event(ActionGroupRevoke, actorID)
		lost.Target = "user:" + auditID(user)
		if err := s.audit.AppendTx(ctx, tx, lost); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("deleting the mapping: %w", err))
	}
	return nil
}

// DropOldIssuers takes away what groups of single sign-on providers gave,
// where the provider is gone or has another issuer now: issuers holds the
// present ones. The server calls it at start, since sessions made through
// the old issuer go on (T171).
func (s *Service) DropOldIssuers(ctx context.Context, issuers map[string]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	held, err := mappings(ctx, tx, `WHERE g.provider <> ? AND EXISTS (SELECT 1 FROM group_holders o WHERE o.mapping_id = g.id)`,
		ProviderDirectory)
	if err != nil {
		return err
	}
	for _, m := range held {
		if issuers[m.Provider] == m.Issuer {
			continue
		}
		holders, err := mappingHolders(ctx, tx, m.ID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM group_holders WHERE mapping_id = ?`, m.ID); err != nil {
			return fmt.Errorf("storing group rights: %w", err)
		}
		for _, user := range holders {
			lost := m.event(ActionGroupRevoke, "")
			lost.Target = "user:" + auditID(user)
			if err := s.audit.AppendTx(ctx, tx, lost); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storing group rights: %w", err)
	}
	return nil
}

func mappingHolders(ctx context.Context, tx *sql.Tx, mappingID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT user_id FROM group_holders WHERE mapping_id = ? ORDER BY user_id`, mappingID)
	if err != nil {
		return nil, fmt.Errorf("listing group rights: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var user string
		if err := rows.Scan(&user); err != nil {
			return nil, fmt.Errorf("listing group rights: %w", err)
		}
		out = append(out, user)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing group rights: %w", err)
	}
	return out, nil
}

// Mappings returns every mapping, ordered by group and target.
func (s *Service) Mappings(ctx context.Context) ([]Mapping, error) { return mappings(ctx, s.db, ``) }

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func mappings(ctx context.Context, q querier, where string, args ...any) ([]Mapping, error) {
	rows, err := q.QueryContext(ctx, `SELECT g.id, g.provider, g.issuer, g.group_key, g.group_name, ifnull(g.workspace_id, ''),
		ifnull(g.folder_id, ''), ifnull((SELECT name FROM workspaces WHERE id = g.workspace_id), ''),
		ifnull((SELECT name FROM folders WHERE id = g.folder_id AND workspace_id = g.workspace_id), ''), g.role, g.fleet, (SELECT count(*) FROM group_holders h WHERE h.mapping_id = g.id)
		FROM group_mappings g `+where+` ORDER BY g.group_name COLLATE NOCASE, g.group_key, g.created_at, g.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("listing group mappings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Mapping{}
	for rows.Next() {
		var m Mapping
		if err := rows.Scan(&m.ID, &m.Provider, &m.Issuer, &m.GroupKey, &m.GroupName, &m.WorkspaceID, &m.FolderID,
			&m.Workspace, &m.Folder, &m.Role, &m.Fleet, &m.Holders); err != nil {
			return nil, fmt.Errorf("listing group mappings: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing group mappings: %w", err)
	}
	return out, nil
}

// GroupIdentity is the account of a provider that groups were read for.
type GroupIdentity struct{ Provider, Issuer, Subject string }

// GroupAnswer is a provider's complete list of the groups of an account, and
// when it was asked for.
type GroupAnswer struct {
	Keys  []string
	Asked time.Time
}

// checkedLayout has a fixed length, so that times compare as text.
const checkedLayout = "2006-01-02T15:04:05.000Z"

func checkedAt(t time.Time) string { return t.UTC().Format(checkedLayout) }

// errOlderAnswer ends a change that a newer answer has overtaken.
var errOlderAnswer = errors.New("a newer answer is stored")

// ApplyGroups makes userID's rights from the provider's groups those of a,
// if the account is linked to from. The caller must not call it with an
// incomplete answer (T172); one older than the last is ignored. Rights given
// by hand do not change. Each right that comes or goes is audited.
func (s *Service) ApplyGroups(ctx context.Context, userID string, from GroupIdentity, a GroupAnswer) error {
	keys := a.Keys
	if len(keys) > maxGroupKeys {
		return ErrInvalidMapping
	}
	err := s.changeHolders(ctx, userID, from.Provider, a.Asked, func(tx *sql.Tx) (map[string]bool, error) {
		var linked int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE id = ? AND disabled = 0
			AND external_provider = ? AND external_issuer = ? AND external_subject = ?`,
			userID, from.Provider, from.Issuer, from.Subject).Scan(&linked); err != nil {
			return nil, fmt.Errorf("reading user: %w", err)
		}
		if linked == 0 {
			return nil, ErrNotLinked
		}
		// One from the future was written before the clock was set back.
		var newer int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM group_checks WHERE user_id = ? AND provider = ? AND checked_at > ? AND checked_at <= ?`,
			userID, from.Provider, checkedAt(a.Asked), checkedAt(time.Now())).Scan(&newer); err != nil {
			return nil, fmt.Errorf("reading group rights: %w", err)
		}
		if newer > 0 {
			return nil, errOlderAnswer
		}
		all, err := mappings(ctx, tx, `WHERE g.provider = ? AND g.issuer = ?`, from.Provider, from.Issuer)
		if err != nil {
			return nil, err
		}
		in := make(map[string]bool, len(keys))
		for _, k := range keys {
			in[k] = true
		}
		want := map[string]bool{}
		for _, m := range all {
			if in[m.GroupKey] {
				want[m.ID] = true
			}
		}
		return want, nil
	})
	if errors.Is(err, errOlderAnswer) {
		return nil
	}
	return err
}

// GroupUser is a user whose groups a provider was asked about.
type GroupUser struct {
	UserID string
	GroupIdentity
}

// GroupUsers lists the users with an answer of provider on record who are
// signed in, in whatever way: their rights must stay current too.
func (s *Service) GroupUsers(ctx context.Context, provider string) ([]GroupUser, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT u.id, u.external_provider, ifnull(u.external_issuer, ''), ifnull(u.external_subject, '')
		FROM group_checks c JOIN users u ON u.id = c.user_id AND u.external_provider = c.provider
		WHERE c.provider = ? AND EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = u.id) ORDER BY c.checked_at, u.id`, provider)
	if err != nil {
		return nil, fmt.Errorf("listing group rights: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []GroupUser
	for rows.Next() {
		var u GroupUser
		if err := rows.Scan(&u.UserID, &u.Provider, &u.Issuer, &u.Subject); err != nil {
			return nil, fmt.Errorf("listing group rights: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing group rights: %w", err)
	}
	return out, nil
}

// ClearGroups takes away what userID has through provider's groups.
func (s *Service) ClearGroups(ctx context.Context, userID, provider string) error {
	return s.changeHolders(ctx, userID, provider, time.Time{}, nil)
}

// changeHolders replaces userID's group rights of provider by the mappings
// want returns, asked for at asked; a nil want removes them all and the record
// of the check.
func (s *Service) changeHolders(ctx context.Context, userID, provider string, asked time.Time, want func(tx *sql.Tx) (map[string]bool, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	next := map[string]bool{}
	if want != nil {
		if next, err = want(tx); err != nil {
			return err
		}
	}
	held, err := mappings(ctx, tx, `WHERE g.provider = ? AND EXISTS
		(SELECT 1 FROM group_holders o WHERE o.mapping_id = g.id AND o.user_id = ?)`, provider, userID)
	if err != nil {
		return err
	}
	var events []audit.Event
	change := func(m Mapping, action, query string) error {
		if _, err := tx.ExecContext(ctx, query, userID, m.ID); err != nil {
			return fmt.Errorf("storing group rights: %w", err)
		}
		ev := m.event(action, "")
		ev.Target = "user:" + auditID(userID)
		events = append(events, ev)
		return nil
	}
	for _, m := range held {
		if next[m.ID] {
			delete(next, m.ID)
			continue
		}
		if err := change(m, ActionGroupRevoke, `DELETE FROM group_holders WHERE user_id = ? AND mapping_id = ?`); err != nil {
			return err
		}
	}
	for _, mappingID := range sortedKeys(next) {
		m, err := mappings(ctx, tx, `WHERE g.id = ?`, mappingID)
		if err != nil {
			return err
		}
		if len(m) != 1 {
			continue
		}
		if err := change(m[0], ActionGroupGrant, `INSERT INTO group_holders (user_id, mapping_id) VALUES (?, ?)`); err != nil {
			return err
		}
	}
	if want == nil {
		_, err = tx.ExecContext(ctx, `DELETE FROM group_checks WHERE user_id = ? AND provider = ?`, userID, provider)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO group_checks (user_id, provider, checked_at) VALUES (?, ?, ?)
			ON CONFLICT (user_id, provider) DO UPDATE SET checked_at = excluded.checked_at`,
			userID, provider, checkedAt(asked))
	}
	if err != nil {
		return fmt.Errorf("storing group rights: %w", err)
	}
	for _, ev := range events {
		if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storing group rights: %w", err)
	}
	return nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// ClearProvider takes away what every user has through provider's groups.
func (s *Service) ClearProvider(ctx context.Context, provider string) error {
	return s.clearWhere(ctx, `provider = ?1`, provider)
}

// DropStaleGroups takes away group rights that nothing keeps current: the
// last answer is an hour old, and the user has no session opened with that
// provider. Such a session is checked again (directory) or ends by itself
// (single sign-on).
func (s *Service) DropStaleGroups(ctx context.Context) error {
	return s.clearWhere(ctx, `checked_at <= ?1 AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = c.user_id
		AND s.via = iif(c.provider = '`+ProviderDirectory+`', 'directory', 'oidc'))`,
		checkedAt(time.Now().Add(-groupRightsAge)))
}

func (s *Service) clearWhere(ctx context.Context, where, arg string) error {
	rows, err := s.db.QueryContext(ctx, `SELECT c.user_id, c.provider FROM group_checks c WHERE `+where, arg) // #nosec G202 -- constant conditions
	if err != nil {
		return fmt.Errorf("listing group rights: %w", err)
	}
	var list [][2]string
	for rows.Next() {
		var v [2]string
		if err := rows.Scan(&v[0], &v[1]); err != nil {
			_ = rows.Close()
			return fmt.Errorf("listing group rights: %w", err)
		}
		list = append(list, v)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("listing group rights: %w", err)
	}
	for _, v := range list {
		if err := s.ClearGroups(ctx, v[0], v[1]); err != nil {
			return err
		}
	}
	return nil
}

// addGroupRights adds to list, workspaceID's members by hand, what they and
// others have there through groups.
func (s *Service) addGroupRights(ctx context.Context, workspaceID string, list []Membership) ([]Membership, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.user_id, u.username, coalesce(u.external_provider, ''), g.group_name,
		ifnull(g.folder_id, ''), g.role, g.fleet
		FROM group_mappings g JOIN group_holders h ON h.mapping_id = g.id JOIN users u ON u.id = h.user_id
		WHERE g.workspace_id = ? ORDER BY u.username, g.group_name, g.id`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing group rights: %w", err)
	}
	defer func() { _ = rows.Close() }()
	at := make(map[string]int, len(list))
	for i, m := range list {
		at[m.UserID] = i
	}
	for rows.Next() {
		m := Membership{WorkspaceID: workspaceID}
		var g GroupRight
		if err := rows.Scan(&m.UserID, &m.Username, &m.ExternalProvider, &g.GroupName, &g.FolderID, &g.Role, &g.Fleet); err != nil {
			return nil, fmt.Errorf("listing group rights: %w", err)
		}
		i, ok := at[m.UserID]
		if !ok {
			i = len(list)
			at[m.UserID], list = i, append(list, m)
		}
		list[i].Groups = append(list[i].Groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing group rights: %w", err)
	}
	slices.SortStableFunc(list, func(a, b Membership) int {
		return strings.Compare(strings.ToLower(a.Username), strings.ToLower(b.Username))
	})
	return list, nil
}

// GroupAdmins returns the groups that make users instance admins, by user.
func (s *Service) GroupAdmins(ctx context.Context) (map[string][]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.user_id, g.group_name FROM group_mappings g
		JOIN group_holders h ON h.mapping_id = g.id WHERE g.role = 'instance_admin' ORDER BY g.group_name`)
	if err != nil {
		return nil, fmt.Errorf("listing group rights: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]string{}
	for rows.Next() {
		var user, name string
		if err := rows.Scan(&user, &name); err != nil {
			return nil, fmt.Errorf("listing group rights: %w", err)
		}
		out[user] = append(out[user], name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing group rights: %w", err)
	}
	return out, nil
}
