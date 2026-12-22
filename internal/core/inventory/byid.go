package inventory

import (
	"context"
	"encoding/json"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// HostsByIDs returns those of the named hosts that vis shows, as the host
// list does, in its order. Unknown and hidden IDs are left out. At most
// MaxPage IDs are taken.
func (s *Service) HostsByIDs(ctx context.Context, vis rbac.VisibleSet, ids []string) ([]HostView, error) {
	if len(ids) == 0 {
		return []HostView{}, nil
	}
	if len(ids) > MaxPage {
		return nil, ErrInvalidPage
	}
	data, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	page, err := s.hostPage(ctx, vis, HostQuery{Limit: MaxPage}, hostsByIDQuery, []any{string(data)})
	if err != nil {
		return nil, err
	}
	return page.Hosts, nil
}

var hostsByIDQuery = hostsQuery("h.id IN (SELECT value FROM json_each(?10))")
