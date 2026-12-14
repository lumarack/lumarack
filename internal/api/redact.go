package api

import (
	"context"
	"fmt"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// folderLister lists the folders a visible set shows.
type folderLister interface {
	Folders(ctx context.Context, vis rbac.VisibleSet) ([]org.Folder, error)
}

// redactor hides, in answers to a folder-scoped member who sees part of a
// workspace, what lies outside their grants (T10.1): the folder an
// inherited setting comes from when it is above their grants (the value
// stays, the source becomes "a parent folder"), and a jump host they may
// not view (Decision 5: its ID is not shown). For every other member it
// changes nothing.
type redactor struct {
	// folders are the folders the member sees; nil when they see all.
	folders map[string]bool
	// jumpVisible reports whether the member may view a jump host.
	jumpVisible func(hostID string) bool
}

// requestRedactor returns the redactor for r. A route that is not declared
// scoped carries no visible set; the router refused folder-scoped members
// on it, so nothing is redacted.
func requestRedactor(r *http.Request, folders folderLister, objects objectAuthorizer) (redactor, error) {
	vis, ok := r.Context().Value(visibleKey{}).(rbac.VisibleSet)
	if !ok {
		return redactor{}, nil
	}
	return newRedactor(r.Context(), vis, folders, objects, actor(r))
}

// newRedactor returns the redactor for a visible set. A set that shows
// everything needs no folder list and redacts nothing.
func newRedactor(ctx context.Context, vis rbac.VisibleSet, folders folderLister, objects objectAuthorizer,
	userID string) (redactor, error) {
	if vis.All() {
		return redactor{}, nil
	}
	if folders == nil {
		return redactor{}, fmt.Errorf("no folder lister configured")
	}
	list, err := folders.Folders(ctx, vis)
	if err != nil {
		return redactor{}, fmt.Errorf("listing visible folders: %w", err)
	}
	seen := make(map[string]bool, len(list))
	for _, f := range list {
		if !f.AncestorOnly {
			seen[f.ID] = true
		}
	}
	ws := vis.WorkspaceID()
	return redactor{folders: seen, jumpVisible: func(hostID string) bool {
		// Any answer but a grant hides it, an internal error included.
		return objects != nil && objects.AuthorizeHost(ctx, userID, rbac.PermView, ws, hostID) == nil
	}}, nil
}

// source hides a resolved setting's folder when the member cannot see it.
func (rd redactor) source(j *resolvedJSON) {
	if rd.folders == nil || j.Source != string(org.SourceFolder) || rd.folders[j.FolderID] {
		return
	}
	j.FolderID, j.Path, j.SourceHidden = "", nil, true
}

// jumpHost hides a jump host value the member may not view.
func (rd redactor) jumpHost(j *resolvedJSON) {
	if rd.folders == nil || j.Value == nil {
		return
	}
	if id, ok := j.Value.(string); ok && rd.jumpVisible(id) {
		return
	}
	j.Value, j.ValueHidden = nil, true
}

// ownJumpHost hides a host's or folder's own jump host setting the member
// may not view, and reports whether it did.
func (rd redactor) ownJumpHost(st *org.Settings) bool {
	if rd.folders == nil || st.JumpHost == nil || rd.jumpVisible(*st.JumpHost) {
		return false
	}
	st.JumpHost = nil
	return true
}

// hostView redacts a host of a list or the host detail.
func (rd redactor) hostView(j *hostJSON) {
	if j.Environment != nil {
		rd.source(j.Environment)
	}
	if j.Tags != nil {
		rd.source(&j.Tags.Inherited)
	}
}
