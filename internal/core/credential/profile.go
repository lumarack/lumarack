package credential

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/lumarack/lumarack/internal/id"
)

// Profile is a credential profile without its secret. CreatedAt and
// RotatedAt are those of its secret; RotatedAt is nil until the secret is
// first replaced.
type Profile struct {
	ID          string
	WorkspaceID string
	Name        string
	Kind        Kind
	SecretType  SecretType
	Username    string
	// Comment is written after the public key of a private key profile.
	Comment   string
	CreatedAt time.Time
	RotatedAt *time.Time
	// LastUsedAt is when the profile last authenticated a connection, or
	// nil if it never did.
	LastUsedAt *time.Time
}

// NewProfile describes a profile to create. Secret stays owned by the
// caller, who should clear it after the call. It formats, logs and
// marshals with the secret redacted (T10).
type NewProfile struct {
	Name       string
	Kind       Kind
	SecretType SecretType
	Username   string
	Secret     []byte
	// Generate, if set, has the service make the private key: one of the
	// Generate constants, with no Secret.
	Generate string
	// Comment is the key's comment, for private key profiles.
	Comment string
}

func (p NewProfile) String() string {
	return fmt.Sprintf("credential.NewProfile{Name:%q Kind:%s SecretType:%s Username:%q Secret:%s}",
		p.Name, p.Kind, p.SecretType, p.Username, redacted(p.Secret))
}

// GoString implements fmt.GoStringer for %#v.
func (p NewProfile) GoString() string { return p.String() }

// Format writes the redacted form for every verb.
func (p NewProfile) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, p.String()) }

// LogValue implements slog.LogValuer.
func (p NewProfile) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", p.Name), slog.String("kind", string(p.Kind)),
		slog.String("secret", redacted(p.Secret)))
}

// MarshalJSON encodes the redacted form.
func (p NewProfile) MarshalJSON() ([]byte, error) { return json.Marshal(p.String()) }

// ProfileUpdate holds the fields to change: nil leaves a field as it is.
// Kind and secret type are fixed after create. Secret stays owned by the
// caller and is redacted like NewProfile's.
type ProfileUpdate struct {
	Name     *string
	Username *string
	Secret   []byte
	Comment  *string
}

func (u ProfileUpdate) String() string {
	name, user := "<nil>", "<nil>"
	if u.Name != nil {
		name = fmt.Sprintf("%q", *u.Name)
	}
	if u.Username != nil {
		user = fmt.Sprintf("%q", *u.Username)
	}
	secret := "<nil>"
	if u.Secret != nil {
		secret = redacted(u.Secret)
	}
	return "credential.ProfileUpdate{Name:" + name + " Username:" + user + " Secret:" + secret + "}"
}

// GoString implements fmt.GoStringer for %#v.
func (u ProfileUpdate) GoString() string { return u.String() }

// Format writes the redacted form for every verb.
func (u ProfileUpdate) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, u.String()) }

// LogValue implements slog.LogValuer.
func (u ProfileUpdate) LogValue() slog.Value { return slog.StringValue(u.String()) }

// MarshalJSON encodes the redacted form.
func (u ProfileUpdate) MarshalJSON() ([]byte, error) { return json.Marshal(u.String()) }

func redacted(b []byte) string {
	if len(b) == 0 {
		return "[EMPTY]"
	}
	return "[REDACTED]"
}

// Audit actions for credential profiles.
const (
	ActionCreate = "credential.create"
	ActionUpdate = "credential.update"
	ActionDelete = "credential.delete"
)

func target(profileID string) string { return "credential:" + auditID(profileID) }

// CreateProfile creates a profile and encrypts its secret, in one
// transaction with its audit event. Names are unique in the workspace,
// ignoring ASCII case. The event records name, kind, secret type and
// username, never the secret.
func (s *Service) CreateProfile(ctx context.Context, actorID, workspaceID string, in NewProfile) (Profile, error) {
	p := Profile{ID: id.New(), WorkspaceID: workspaceID, Kind: in.Kind, SecretType: in.SecretType}
	ev := newEvent(ActionCreate, actorID, workspaceID, target(p.ID))
	// A key is generated before the transaction, so that the database is
	// not locked while it is computed.
	var generated []byte
	var genErr error
	if in.Generate != "" {
		if in.Kind == KindSSH && in.SecretType == SecretPrivateKey && len(in.Secret) == 0 {
			generated, genErr = generateKey(in.Generate)
		} else {
			genErr = ErrInvalidGenerate
		}
		defer clear(generated)
	}
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		var err error
		if p.Name, err = cleanName(in.Name); err != nil {
			return err
		}
		ev.Details["name"] = p.Name
		if !validKind(in.Kind, in.SecretType) {
			return ErrInvalidKind
		}
		ev.Details["kind"], ev.Details["secret_type"] = string(p.Kind), string(p.SecretType)
		if !validUsername(in.Kind, in.Username) {
			return ErrInvalidUsername
		}
		p.Username = in.Username
		ev.Details["username"] = p.Username
		if !validComment(in.Comment) || (in.Comment != "" && in.SecretType != SecretPrivateKey) {
			return ErrInvalidComment
		}
		p.Comment = in.Comment
		var secret []byte
		if in.Generate != "" {
			if genErr != nil {
				return genErr
			}
			secret, ev.Details["generated"] = generated, in.Generate
		} else {
			if secret, err = checkSecret(in.SecretType, in.Secret); err != nil {
				return err
			}
			if in.SecretType == SecretPrivateKey {
				defer clear(secret)
			}
		}
		if err := workspaceExists(ctx, tx, workspaceID); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM credential_profiles WHERE workspace_id = ?`,
			workspaceID).Scan(&count); err != nil {
			return fmt.Errorf("counting profiles: %w", err)
		}
		if count >= MaxProfiles {
			return ErrTooMany
		}
		if err := nameFree(ctx, tx, workspaceID, p.ID, p.Name); err != nil {
			return err
		}
		secretID, err := s.vault.PutBoundSecretTx(ctx, tx, binding(workspaceID, p.ID, p.Kind, p.SecretType), secret)
		if err != nil {
			return fmt.Errorf("storing secret: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO credential_profiles
			(id, workspace_id, name, kind, secret_type, username, secret_ref, key_comment)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ID, workspaceID, p.Name, string(p.Kind), string(p.SecretType), p.Username, secretID, p.Comment); err != nil {
			return fmt.Errorf("creating profile: %w", err)
		}
		p, err = profile(ctx, tx, workspaceID, p.ID)
		return err
	})
	if err != nil {
		return Profile{}, err
	}
	return p, nil
}

// UpdateProfile renames a profile, changes its username, or replaces its
// secret (re-encrypted with a new nonce). The event lists the changed
// fields; it has the new name and username, never the secret.
func (s *Service) UpdateProfile(ctx context.Context, actorID, workspaceID, profileID string, u ProfileUpdate) (Profile, error) {
	var p Profile
	ev := newEvent(ActionUpdate, actorID, workspaceID, target(profileID))
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		cur, secretRef, err := profileRow(ctx, tx, workspaceID, profileID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["kind"], ev.Details["secret_type"] = cur.Name, string(cur.Kind), string(cur.SecretType)
		changed := []string{}
		if u.Name != nil {
			name, err := cleanName(*u.Name)
			if err != nil {
				return err
			}
			if name != cur.Name {
				if err := nameFree(ctx, tx, workspaceID, cur.ID, name); err != nil {
					return err
				}
				changed = append(changed, "name")
				ev.Details["old_name"], ev.Details["name"] = cur.Name, name
				cur.Name = name
			}
		}
		if u.Username != nil {
			if !validUsername(cur.Kind, *u.Username) {
				return ErrInvalidUsername
			}
			if *u.Username != cur.Username {
				changed = append(changed, "username")
				ev.Details["old_username"] = cur.Username
				cur.Username = *u.Username
			}
		}
		ev.Details["username"] = cur.Username
		if u.Comment != nil {
			if !validComment(*u.Comment) || (*u.Comment != "" && cur.SecretType != SecretPrivateKey) {
				return ErrInvalidComment
			}
			if *u.Comment != cur.Comment {
				changed = append(changed, "comment")
				cur.Comment = *u.Comment
			}
		}
		if u.Secret != nil {
			secret, err := checkSecret(cur.SecretType, u.Secret)
			if err != nil {
				return err
			}
			if cur.SecretType == SecretPrivateKey {
				defer clear(secret)
			}
			bind := binding(workspaceID, cur.ID, cur.Kind, cur.SecretType)
			if secretRef.Valid {
				// Also binds a secret written before T2.3b.
				err = s.vault.ReplaceBoundSecretTx(ctx, tx, secretRef.String, bind, secret)
			} else {
				// A profile written without a secret gets one now.
				secretRef.String, err = s.vault.PutBoundSecretTx(ctx, tx, bind, secret)
				secretRef.Valid = err == nil
			}
			if err != nil {
				return fmt.Errorf("storing secret: %w", err)
			}
			changed = append(changed, "secret")
		}
		ev.Details["changed"] = changed
		if _, err := tx.ExecContext(ctx, `UPDATE credential_profiles SET name = ?, username = ?, secret_ref = ?, key_comment = ?
			WHERE workspace_id = ? AND id = ?`, cur.Name, cur.Username, secretRef, cur.Comment, workspaceID, cur.ID); err != nil {
			return fmt.Errorf("updating profile: %w", err)
		}
		p, err = profile(ctx, tx, workspaceID, cur.ID)
		return err
	})
	if err != nil {
		return Profile{}, err
	}
	return p, nil
}

// DeleteProfile deletes a profile and its secret. A profile that folder
// settings or host overrides name is refused (ErrInUse) until they change,
// so that no host silently loses its credential.
func (s *Service) DeleteProfile(ctx context.Context, actorID, workspaceID, profileID string) error {
	ev := newEvent(ActionDelete, actorID, workspaceID, target(profileID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		p, secretRef, err := profileRow(ctx, tx, workspaceID, profileID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["kind"] = p.Name, string(p.Kind)
		ev.Details["secret_type"], ev.Details["username"] = string(p.SecretType), p.Username
		folders, hosts, err := references(ctx, tx, workspaceID, p.ID)
		if err != nil {
			return err
		}
		if folders > 0 || hosts > 0 {
			ev.Details["used_by_folders"], ev.Details["used_by_hosts"] = folders, hosts
			return ErrInUse
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM credential_profiles WHERE workspace_id = ? AND id = ?`,
			workspaceID, p.ID); err != nil {
			return fmt.Errorf("deleting profile: %w", err)
		}
		if secretRef.Valid {
			if err := s.vault.DeleteSecretTx(ctx, tx, secretRef.String); err != nil {
				return fmt.Errorf("deleting secret: %w", err)
			}
		}
		return nil
	})
}

// references counts the folders whose settings and the hosts whose
// overrides name profileID, as either profile.
func references(ctx context.Context, q queryRower, workspaceID, profileID string) (folders, hosts int, err error) {
	err = q.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM folders WHERE workspace_id = ?1 AND
			(json_extract(settings, '$.ssh_credential_profile') = ?2 OR json_extract(settings, '$.bmc_credential_profile') = ?2)),
		(SELECT count(*) FROM hosts WHERE workspace_id = ?1 AND
			(json_extract(setting_overrides, '$.ssh_credential_profile') = ?2 OR json_extract(setting_overrides, '$.bmc_credential_profile') = ?2))
		+ (SELECT count(DISTINCT host_id) FROM remote_endpoints WHERE workspace_id = ?1 AND credential_profile = ?2)`,
		workspaceID, profileID).Scan(&folders, &hosts)
	if err != nil {
		return 0, 0, fmt.Errorf("checking profile references: %w", err)
	}
	return folders, hosts, nil
}

// Profile returns one profile of the workspace.
func (s *Service) Profile(ctx context.Context, workspaceID, profileID string) (Profile, error) {
	return profile(ctx, s.db, workspaceID, profileID)
}

// Profiles returns the workspace's profiles by name, ignoring ASCII case.
func (s *Service) Profiles(ctx context.Context, workspaceID string) ([]Profile, error) {
	rows, err := s.db.QueryContext(ctx, profileSelect+` WHERE p.workspace_id = ?
		ORDER BY p.name COLLATE NOCASE, p.id`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing profiles: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Profile{}
	for rows.Next() {
		p, _, err := scanProfile(rows, workspaceID)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing profiles: %w", err)
	}
	return out, nil
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// profileSelect reads a profile with its secret's dates. The secrets row
// is joined for created_at and rotated_at only; ciphertext and nonce stay
// with the vault.
const profileSelect = `SELECT p.id, p.name, p.kind, p.secret_type, p.username, p.secret_ref,
	coalesce(s.created_at, ''), s.rotated_at, p.last_used_at, p.key_comment
	FROM credential_profiles p LEFT JOIN secrets s ON s.id = p.secret_ref`

type scanner interface{ Scan(dest ...any) error }

func scanProfile(row scanner, workspaceID string) (Profile, sql.NullString, error) {
	p := Profile{WorkspaceID: workspaceID}
	var (
		kind, secretType, created string
		secretRef, rotated, used  sql.NullString
	)
	if err := row.Scan(&p.ID, &p.Name, &kind, &secretType, &p.Username, &secretRef, &created, &rotated,
		&used, &p.Comment); err != nil {
		return Profile{}, sql.NullString{}, err
	}
	p.Kind, p.SecretType = Kind(kind), SecretType(secretType)
	if created != "" {
		t, err := time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return Profile{}, sql.NullString{}, fmt.Errorf("reading profile: %w", err)
		}
		p.CreatedAt = t
	}
	if rotated.Valid {
		t, err := time.Parse(time.RFC3339Nano, rotated.String)
		if err != nil {
			return Profile{}, sql.NullString{}, fmt.Errorf("reading profile: %w", err)
		}
		p.RotatedAt = &t
	}
	if used.Valid {
		t, err := time.Parse(time.RFC3339Nano, used.String)
		if err != nil {
			return Profile{}, sql.NullString{}, fmt.Errorf("reading profile: %w", err)
		}
		p.LastUsedAt = &t
	}
	return p, secretRef, nil
}

func profileRow(ctx context.Context, q queryRower, workspaceID, profileID string) (Profile, sql.NullString, error) {
	p, ref, err := scanProfile(q.QueryRowContext(ctx, profileSelect+` WHERE p.workspace_id = ? AND p.id = ?`,
		workspaceID, profileID), workspaceID)
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, sql.NullString{}, ErrNotFound
	}
	if err != nil {
		return Profile{}, sql.NullString{}, fmt.Errorf("reading profile: %w", err)
	}
	return p, ref, nil
}

func profile(ctx context.Context, q queryRower, workspaceID, profileID string) (Profile, error) {
	p, _, err := profileRow(ctx, q, workspaceID, profileID)
	return p, err
}

func workspaceExists(ctx context.Context, q queryRower, workspaceID string) error {
	var ok bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM workspaces WHERE id = ?)`,
		workspaceID).Scan(&ok); err != nil {
		return fmt.Errorf("reading workspace: %w", err)
	}
	if !ok {
		return ErrNotFound
	}
	return nil
}

func nameFree(ctx context.Context, q queryRower, workspaceID, profileID, name string) error {
	var taken bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM credential_profiles
		WHERE workspace_id = ? AND name = ? COLLATE NOCASE AND id <> ?)`,
		workspaceID, name, profileID).Scan(&taken); err != nil {
		return fmt.Errorf("checking profile name: %w", err)
	}
	if taken {
		return ErrNameTaken
	}
	return nil
}
