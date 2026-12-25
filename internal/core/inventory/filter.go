package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Bounds on a filter.
const (
	// MaxFilterBytes is the largest filter document accepted.
	MaxFilterBytes = 4096
	// MaxFilterDepth is how many groups (all, any, not) may nest.
	MaxFilterDepth = 5
	// MaxFilterConditions is how many conditions one filter may hold, and
	// how many entries one group may hold.
	MaxFilterConditions = 32
	// MaxFilterValues is how many values one "in" condition may list.
	MaxFilterValues = 32
	// maxFilterID is the longest folder ID a condition may name.
	maxFilterID = 64
	// filterTimeout bounds one page of filtered hosts, so that repeated
	// previews of a costly filter cannot hold the database.
	filterTimeout = 5 * time.Second
)

// ErrInvalidFilter means a filter is not valid; the wrapped text says why
// and never contains the filter's own text.
var ErrInvalidFilter = errors.New("filter is not valid")

func invalidFilter(why string) error { return fmt.Errorf("%w: %s", ErrInvalidFilter, why) }

// Filter is a parsed, validated filter. Its zero value is not valid; get
// one from ParseFilter.
type Filter struct{ root *node }

// node is a group ("all", "any"), a negation ("not"), or a condition on
// field with op and values.
type node struct {
	group     string
	children  []node
	field, op string
	values    []string
}

// rawNode is one filter object as sent. Exactly one of All, Any, Not, or
// the condition keys is present.
type rawNode struct {
	All   json.RawMessage `json:"all"`
	Any   json.RawMessage `json:"any"`
	Not   json.RawMessage `json:"not"`
	Field *string         `json:"field"`
	Op    *string         `json:"op"`
	Value json.RawMessage `json:"value"`
}

// endpointKinds are the kinds an endpoint condition may name.
var endpointKinds = []string{"ssh", "bmc", "https"}

// ParseFilter decodes a filter strictly and checks every bound: at most
// MaxFilterBytes, exactly one JSON object, no unknown keys, fields or ops,
// groups nested at most MaxFilterDepth deep, at most MaxFilterConditions
// conditions, and every value valid for its field.
func ParseFilter(data []byte) (Filter, error) {
	if len(data) > MaxFilterBytes {
		return Filter{}, invalidFilter("larger than 4096 bytes")
	}
	p := parser{}
	root, err := p.parse(data, 0)
	if err != nil {
		return Filter{}, err
	}
	return Filter{root: &root}, nil
}

type parser struct{ conditions int }

// decodeStrict decodes exactly one JSON value into v, refusing unknown
// object keys.
func decodeStrict(data []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

func (p *parser) parse(data []byte, depth int) (node, error) {
	var raw rawNode
	if !decodeStrict(data, &raw) {
		return node{}, invalidFilter("each filter is an object with all, any, not, or field, op and value")
	}
	isCondition := raw.Field != nil || raw.Op != nil || raw.Value != nil
	present := 0
	for _, set := range []bool{raw.All != nil, raw.Any != nil, raw.Not != nil, isCondition} {
		if set {
			present++
		}
	}
	if present != 1 {
		return node{}, invalidFilter("each filter is exactly one of all, any, not or a condition")
	}
	if isCondition {
		return p.condition(raw)
	}
	if depth >= MaxFilterDepth {
		return node{}, invalidFilter("groups nest at most 5 deep")
	}
	if raw.Not != nil {
		child, err := p.parse(raw.Not, depth+1)
		if err != nil {
			return node{}, err
		}
		return node{group: "not", children: []node{child}}, nil
	}
	group, list := "all", raw.All
	if raw.Any != nil {
		group, list = "any", raw.Any
	}
	var items []json.RawMessage
	if !decodeStrict(list, &items) || len(items) == 0 || len(items) > MaxFilterConditions {
		return node{}, invalidFilter("all and any hold a list of 1 to 32 filters")
	}
	n := node{group: group, children: make([]node, 0, len(items))}
	for _, item := range items {
		child, err := p.parse(item, depth+1)
		if err != nil {
			return node{}, err
		}
		n.children = append(n.children, child)
	}
	return n, nil
}

// condition validates a condition: a known field and op, and a value of
// the field's type and bounds.
func (p *parser) condition(raw rawNode) (node, error) {
	p.conditions++
	if p.conditions > MaxFilterConditions {
		return node{}, invalidFilter("at most 32 conditions")
	}
	if raw.Field == nil || raw.Op == nil || raw.Value == nil {
		return node{}, invalidFilter("a condition has field, op and value")
	}
	n := node{field: *raw.Field, op: *raw.Op}
	valid, ok := conditionValues[n.field+" "+n.op]
	if !ok {
		return node{}, invalidFilter("unknown field or op")
	}
	if n.op == "in" {
		if !decodeStrict(raw.Value, &n.values) || len(n.values) == 0 || len(n.values) > MaxFilterValues {
			return node{}, invalidFilter("in takes a list of 1 to 32 values")
		}
	} else {
		var v string
		if !decodeStrict(raw.Value, &v) {
			return node{}, invalidFilter("the value must be a string")
		}
		n.values = []string{v}
	}
	for _, v := range n.values {
		if !valid(v) {
			return node{}, invalidFilter("a value is not valid for its field")
		}
	}
	return n, nil
}

// conditionValues maps each allowed "field op" to the check of its values.
var conditionValues = map[string]func(string) bool{
	"name eq":           validFilterName,
	"name contains":     validFilterName,
	"name prefix":       validFilterName,
	"text contains":     validFilterName,
	"tag has":           org.ValidTag,
	"tag has_key":       func(k string) bool { return !strings.Contains(k, ":") && org.ValidTag(k+":x") },
	"environment eq":    func(e string) bool { return slices.Contains(org.Environments, e) },
	"environment in":    func(e string) bool { return slices.Contains(org.Environments, e) },
	"folder under":      validFilterID,
	"endpoint has_kind": func(k string) bool { return slices.Contains(endpointKinds, k) },
	"driver eq":         func(d string) bool { return d != "" && slices.Contains(BMCDrivers, d) },
}

// validFilterName accepts a name as CreateHost would store it, untrimmed.
func validFilterName(v string) bool {
	clean, err := org.CleanName(v)
	return err == nil && clean == v
}

// validFilterID accepts an ID of at most maxFilterID bytes of printable
// text; an ID that does not exist in the workspace matches nothing.
func validFilterID(v string) bool {
	if v == "" || len(v) > maxFilterID || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// SQL expressions of a host's resolved environment and default tags, over
// the hosts row h and its folder's row t of hostsQuery's tree.
const (
	envSQL = `h.setting_overrides ->> '$.environment', t.environment ->> '$'`

	defaultTagsSQL = `CASE WHEN coalesce(json_type(h.setting_overrides, '$.default_tags'), 'null') <> 'null'
		THEN h.setting_overrides -> '$.default_tags' ELSE t.default_tags END`

	ownTagSQL = `EXISTS (SELECT 1 FROM host_tags ht
		JOIN tags g ON g.workspace_id = ht.workspace_id AND g.id = ht.tag_id
		WHERE ht.workspace_id = ?1 AND ht.host_id = h.id AND `

	defaultTagSQL = `EXISTS (SELECT 1 FROM json_each(` + defaultTagsSQL + `) j WHERE j.type = 'text' AND `
)

// conditionSQL maps each "field op" to its SQL fragment. Every %[1]s is
// the condition's one parameter; "environment in" lists its parameters in
// %[1]s. Workspace scoping is ?1 and the folder depth bound ?2.
var conditionSQL = map[string]string{
	"name eq":       `h.name = %[1]s COLLATE NOCASE`,
	"name contains": `h.name LIKE %[1]s ESCAPE '\'`,
	"name prefix":   `h.name LIKE %[1]s ESCAPE '\'`,
	// What a person types to find a host: its name, the address of any way to
	// reach it, its own and inherited tags, and its folder's path. All of it is
	// what a member who may list the host sees of it: the tree gives a
	// folder-scoped member the names of the folders above theirs (T81).
	"text contains": `h.name LIKE %[1]s ESCAPE '\'
		OR EXISTS (SELECT 1 FROM endpoints e WHERE e.host_id = h.id AND e.address LIKE %[1]s ESCAPE '\')
		OR EXISTS (SELECT 1 FROM remote_endpoints r WHERE r.workspace_id = ?1 AND r.host_id = h.id AND r.address LIKE %[1]s ESCAPE '\')
		OR EXISTS (SELECT 1 FROM telnet_endpoints n WHERE n.workspace_id = ?1 AND n.host_id = h.id AND n.address LIKE %[1]s ESCAPE '\')
		OR coalesce(t.path LIKE %[1]s ESCAPE '\', 0)
		OR ` + ownTagSQL + `g.key || ':' || g.value LIKE %[1]s ESCAPE '\')
		OR ` + defaultTagSQL + `j.value LIKE %[1]s ESCAPE '\')`,
	"tag has": `(` + ownTagSQL + `g.key || ':' || g.value = %[1]s) OR ` +
		defaultTagSQL + `j.value = %[1]s))`,
	"tag has_key": `(` + ownTagSQL + `g.key = %[1]s) OR ` +
		defaultTagSQL + `substr(j.value, 1, instr(j.value, ':') - 1) = %[1]s))`,
	"environment eq": `coalesce(coalesce(` + envSQL + `) = %[1]s, 0)`,
	"environment in": `coalesce(coalesce(` + envSQL + `) IN (%[1]s), 0)`,
	"folder under": `coalesce(h.folder_id IN (WITH RECURSIVE sub (id, depth) AS (
			SELECT id, 1 FROM folders WHERE workspace_id = ?1 AND id = %[1]s
			UNION ALL
			SELECT f.id, s.depth + 1 FROM folders f JOIN sub s ON f.parent_id = s.id
			WHERE f.workspace_id = ?1 AND s.depth < ?2)
		SELECT id FROM sub), 0)`,
	"endpoint has_kind": `(EXISTS (SELECT 1 FROM endpoints e WHERE e.host_id = h.id AND e.kind = %[1]s)
		OR EXISTS (SELECT 1 FROM remote_endpoints r WHERE r.workspace_id = h.workspace_id AND r.host_id = h.id AND r.kind = %[1]s))`,
	"driver eq": `EXISTS (SELECT 1 FROM endpoints e WHERE e.host_id = h.id AND e.kind = 'bmc' AND e.driver = %[1]s)`,
}

// likeEscaper escapes LIKE's wildcards and its escape character.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// compiler builds a filter's SQL condition from constant fragments only;
// every value becomes a numbered parameter starting at first.
type compiler struct {
	sql   strings.Builder
	args  []any
	first int
}

func (c *compiler) param(v string) string {
	c.args = append(c.args, v)
	return "?" + strconv.Itoa(c.first+len(c.args)-1)
}

// compile returns the filter's SQL condition and its arguments, numbered
// from first.
func (f Filter) compile(first int) (string, []any) {
	c := compiler{first: first}
	c.node(*f.root)
	return c.sql.String(), c.args
}

func (c *compiler) node(n node) {
	switch n.group {
	case "not":
		c.sql.WriteString("NOT (")
		c.node(n.children[0])
		c.sql.WriteString(")")
	case "all", "any":
		join := " AND "
		if n.group == "any" {
			join = " OR "
		}
		c.sql.WriteString("(")
		for i, child := range n.children {
			if i > 0 {
				c.sql.WriteString(join)
			}
			c.node(child)
		}
		c.sql.WriteString(")")
	default:
		c.condition(n)
	}
}

func (c *compiler) condition(n node) {
	params := make([]string, 0, len(n.values))
	for _, v := range n.values {
		switch n.op {
		case "contains":
			v = "%" + likeEscaper.Replace(v) + "%"
		case "prefix":
			v = likeEscaper.Replace(v) + "%"
		}
		params = append(params, c.param(v))
	}
	c.sql.WriteString("(")
	fmt.Fprintf(&c.sql, conditionSQL[n.field+" "+n.op], strings.Join(params, ", "))
	c.sql.WriteString(")")
}

// FilterHosts returns a page of the hosts of vis's workspace that vis shows
// and that match f, in the order and with the paging of Hosts. A folder or
// tag of another workspace matches nothing, and so does a folder vis hides:
// the visible-folders condition applies before f, so a filter naming a
// hidden folder answers like one naming a missing folder (T10.1).
func (s *Service) FilterHosts(ctx context.Context, vis rbac.VisibleSet, f Filter, q HostQuery) (HostPage, error) {
	if f.root == nil {
		return HostPage{}, invalidFilter("empty filter")
	}
	ctx, cancel := context.WithTimeout(ctx, filterTimeout)
	defer cancel()
	where, args := f.compile(hostsQueryParams + 1)
	return s.hostPage(ctx, vis, q, hostsQuery(where), args)
}

// Canonical returns the filter's canonical JSON: no whitespace, keys in
// order, one key per object, and a list value only for "in". A filter is
// stored in this form, never as the client sent it, so that the stored text
// says exactly what runs: the decoder matches keys ignoring case and keeps
// the last of a repeated key. Canonical refuses a filter whose canonical
// form is not itself a valid filter of at most MaxFilterBytes.
func (f Filter) Canonical() ([]byte, error) {
	if f.root == nil {
		return nil, invalidFilter("empty filter")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(f.root.canonical()); err != nil {
		return nil, fmt.Errorf("encoding filter: %w", err)
	}
	data := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if _, err := ParseFilter(data); err != nil {
		return nil, err
	}
	return data, nil
}

// MarshalJSON encodes the filter in canonical form, or null for the zero
// Filter.
func (f Filter) MarshalJSON() ([]byte, error) {
	if f.root == nil {
		return []byte("null"), nil
	}
	return f.Canonical()
}

func (n node) canonical() map[string]any {
	switch n.group {
	case "not":
		return map[string]any{"not": n.children[0].canonical()}
	case "all", "any":
		list := make([]any, 0, len(n.children))
		for _, c := range n.children {
			list = append(list, c.canonical())
		}
		return map[string]any{n.group: list}
	}
	var value any = n.values[0]
	if n.op == "in" {
		value = n.values
	}
	return map[string]any{"field": n.field, "op": n.op, "value": value}
}
