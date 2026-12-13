package vmedia

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/url"
	"time"

	rf "github.com/lumarack/lumarack/internal/core/redfish"
)

// maxMatchURL bounds an Image value Match parses.
const maxMatchURL = 4 << 10

// redfishTokens adapts the service to the Redfish service's token store
// (T9.9b), mapping its errors to the Redfish service's.
type redfishTokens struct{ s *Service }

var _ rf.MediaTokens = redfishTokens{}

// RedfishTokens returns the service as the Redfish service's image library
// and token store.
func (s *Service) RedfishTokens() rf.MediaTokens { return redfishTokens{s} }

func (a redfishTokens) Scheme() string { return a.s.Scheme() }

func (a redfishTokens) Images(ctx context.Context) ([]rf.LibraryImage, error) {
	list, err := a.s.Images(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]rf.LibraryImage, 0, len(list))
	for _, im := range list {
		out = append(out, libraryImage(im))
	}
	return out, nil
}

func libraryImage(im Image) rf.LibraryImage {
	return rf.LibraryImage{Name: im.Name, Size: im.Size, ModTime: im.ModTime.UTC(), SHA256: im.SHA256,
		HashFailed: im.HashFailed}
}

func (a redfishTokens) Issue(ctx context.Context, userID, workspaceID, endpointID, slot, image string, ttl time.Duration,
) (rf.MediaToken, error) {
	is, err := a.s.Issue(ctx, IssueRequest{UserID: userID, WorkspaceID: workspaceID, EndpointID: endpointID,
		Slot: slot, Image: image, TTL: ttl})
	switch {
	case err == nil:
		return rf.MediaToken{ID: is.ID, URL: rf.NewMediaURL(is.URL.Reveal()), Image: libraryImage(is.Image),
			Scheme: is.Scheme, Expires: is.Expires}, nil
	case errors.Is(err, ErrNoImage):
		return rf.MediaToken{}, rf.ErrNoImage
	case errors.Is(err, ErrTTL):
		return rf.MediaToken{}, rf.ErrInvalidMedia
	case errors.Is(err, ErrEndpoint):
		return rf.MediaToken{}, rf.ErrNotFound
	case errors.Is(err, ErrAddress):
		return rf.MediaToken{}, rf.ErrMediaAddress
	case errors.Is(err, ErrTooMany):
		return rf.MediaToken{}, rf.ErrMediaTooMany
	}
	return rf.MediaToken{}, err
}

func (a redfishTokens) RevokeSlot(ctx context.Context, userID, workspaceID, endpointID, slot, reason string) ([]string, error) {
	return a.s.RevokeSlot(ctx, userID, workspaceID, endpointID, slot, reason)
}

// Revoke revokes a token of the workspace with reason; one already gone
// is not an error.
func (a redfishTokens) Revoke(ctx context.Context, userID, workspaceID, tokenID, reason string) error {
	s := a.s
	s.mu.Lock()
	tok := s.byID[tokenID]
	s.mu.Unlock()
	if tok == nil || tok.workspaceID != workspaceID {
		return nil
	}
	return s.revoke(ctx, tok, userID, reason)
}

// Match reports whether imageURL, a BMC's VirtualMedia Image, is the URL
// of a live token of this workspace's endpoint, by the SHA-256 of its
// token: it returns the token's ID and image name. It never returns or
// keeps the URL or the token (T9.9 M6).
func (a redfishTokens) Match(workspaceID, endpointID, imageURL string) (string, string, bool) {
	if len(imageURL) > maxMatchURL {
		return "", "", false
	}
	u, err := url.Parse(imageURL)
	if err != nil || u.RawPath != "" {
		return "", "", false
	}
	raw, name, ok := parseTokenPath(u.Path)
	if !ok {
		return "", "", false
	}
	sum := sha256.Sum256(raw)
	clear(raw)
	s := a.s
	s.mu.Lock()
	tok := s.byHash[sum]
	s.mu.Unlock()
	if tok == nil || subtle.ConstantTimeCompare(tok.hash[:], sum[:]) != 1 || tok.workspaceID != workspaceID ||
		tok.endpointID != endpointID || tok.f.name != name {
		return "", "", false
	}
	return tok.id, name, true
}
