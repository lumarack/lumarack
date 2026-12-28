package credential

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential/keyfile"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// The kinds of key a new profile can have generated for it (R0.10).
const (
	GenerateEd25519 = "ed25519"
	GenerateRSA3072 = "rsa3072"
	GenerateRSA4096 = "rsa4096"
)

const maxKeyCommentBytes = 128

// ActionPublicKey is audited each time a stored private key is opened to
// show its public key.
const ActionPublicKey = "credential.public_key"

var (
	// ErrInvalidGenerate is a key type that cannot be generated, or a
	// request that also gives a secret.
	ErrInvalidGenerate = errors.New("credential: a generated key is ed25519, rsa3072 or rsa4096, with no secret given")
	// ErrInvalidComment is a key comment that could not be written after a
	// public key, or a comment on a profile without a key.
	ErrInvalidComment = errors.New("credential: invalid key comment")
)

// validComment accepts a comment that fits on the one line of an
// authorized_keys entry.
func validComment(c string) bool {
	if len(c) > maxKeyCommentBytes || !utf8.ValidString(c) || strings.TrimSpace(c) != c {
		return false
	}
	for _, r := range c {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// generateKey returns a new private key in the form stored for a profile.
// The caller clears it.
func generateKey(kind string) ([]byte, error) {
	var (
		key any
		err error
	)
	switch kind {
	case GenerateEd25519:
		var private ed25519.PrivateKey
		_, private, err = ed25519.GenerateKey(rand.Reader)
		defer clear(private)
		key = private
	case GenerateRSA3072:
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	case GenerateRSA4096:
		key, err = rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, ErrInvalidGenerate
	}
	if err != nil {
		return nil, fmt.Errorf("generating key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, fmt.Errorf("encoding generated key: %w", err)
	}
	defer clear(block.Bytes)
	return pem.EncodeToMemory(block), nil
}

// PublicKey returns the authorized_keys line of a private key profile, for
// installing on a server. The private key never leaves the service. Like
// Reveal it needs manage_credentials, is refused while the vault is sealed,
// and every attempt is audited as credential.public_key.
func (s *Service) PublicKey(ctx context.Context, actorID, workspaceID, profileID string) (string, error) {
	var line string
	ev := newEvent(ActionPublicKey, actorID, workspaceID, target(profileID))
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := s.authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID); err != nil {
			return err
		}
		p, secretRef, err := profileRow(ctx, tx, workspaceID, profileID)
		if err != nil {
			return err
		}
		ev.Details["name"] = p.Name
		if p.SecretType != SecretPrivateKey {
			return ErrWrongKind
		}
		if p.KeyUnproven {
			return ErrKeyUnproven
		}
		secret, err := s.open(ctx, tx, p, secretRef)
		if err != nil {
			return err
		}
		defer clear(secret)
		// A locked file shows its public half without its passphrase; that
		// both belong together was proved before it was stored.
		f, err := keyfile.Read(secret)
		if err != nil {
			return ErrUnreadable
		}
		defer f.Close()
		if f.Public() == nil {
			return ErrUnreadable
		}
		line = strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(f.Public())), "\n")
		if p.Comment != "" {
			line += " " + p.Comment
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return line, nil
}
