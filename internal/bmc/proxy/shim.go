package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
)

// shimPath is the script that every page of a panel loads first. Panels are
// written for the card's own address: a script asks for https on the page's
// host although the desktop app serves the page by http, or names the card's
// address, as consoles do. The script sends both to this proxy host instead.
// A card that is known by a name still calls itself by its IP address, so the
// script also knows the address that was dialled. Links to other devices stay
// what they are.
// It also gives an Authorization header that the page sets a name of its own,
// so that typedLogin can tell it from one that the browser adds.
// It only saves calls that the page's policy would refuse: a script that goes
// around it still reaches nothing but this host (T225).
const shimPath = "/.lumarack/panel.js"

const shimTag = `<script src="` + shimPath + `"></script>`

// shimScript has the card's hosts in place of CARDS, as a JSON list, and
// typedHeader in place of TYPED.
const shimScript = `(() => {
  'use strict';
  const cards = CARDS, here = location, ws = here.protocol === 'https:' ? 'wss:' : 'ws:';
  const fix = (v) => {
    try {
      const s = String(v);
      if (!/^\s*((https?|wss?):|\/\/)/i.test(s)) return v;
      const u = new URL(s, here.href);
      if (u.hostname !== here.hostname && !cards.includes(u.hostname)) return v;
      u.protocol = /^ws/.test(u.protocol) ? ws : here.protocol;
      u.hostname = here.hostname;
      u.port = here.port;
      return u.href;
    } catch (e) {
      return v;
    }
  };
  const first = (o, k) => {
    const f = o && o[k];
    if (typeof f === 'function') o[k] = function (u, ...a) { return f.call(this, ...(arguments.length ? [fix(u)] : []), ...a); };
  };
  const open = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u, ...a) { return open.call(this, m, fix(u), ...a); };
  const auth = 'authorization', typed = 'TYPED';
  const set = XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.setRequestHeader = function (n, ...a) { return set.call(this, String(n).toLowerCase() === auth ? typed : n, ...a); };
  const fetch_ = window.fetch;
  window.fetch = async function (r, i) {
    if (!(r instanceof Request)) r = fix(r);
    else if (fix(r.url) !== r.url) r = new Request(fix(r.url), r);
    if (!(r instanceof Request) && !(i && i.headers)) return fetch_.call(window, r, i);
    const q = new Request(r, i);
    if (q.headers.has(auth)) {
      q.headers.set(typed, q.headers.get(auth));
      q.headers.delete(auth);
    }
    return fetch_.call(window, q);
  };
  for (const k of ['WebSocket', 'EventSource']) {
    window[k] = new Proxy(window[k], { construct: (t, a, n) => Reflect.construct(t, a.length ? [fix(a[0]), ...a.slice(1)] : a, n) });
  }
  first(window, 'open');
  first(Navigator.prototype, 'sendBeacon');
  const link = (a) => {
    const to = a.hasAttribute('href') ? fix(a.href) : '';
    if (to && to !== a.href) a.href = to;
  };
  const click = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function () { link(this); return click.call(this); };
  addEventListener('click', (e) => {
    const a = e.target instanceof Element && e.target.closest('a[href]');
    if (a instanceof HTMLAnchorElement) link(a);
  }, true);
})();
`

// shim answers shimPath to a page of ps.
func (s *Service) shim(w http.ResponseWriter, ps *session) {
	hosts := []string{canonHost(ps.ready.Address)}
	if d := ps.dialed.Load(); d != nil && *d != hosts[0] {
		hosts = append(hosts, *d)
	}
	for i, h := range hosts {
		if strings.Contains(h, ":") {
			hosts[i] = "[" + h + "]"
		}
	}
	cards, err := json.Marshal(hosts)
	if err != nil {
		s.page(w, http.StatusInternalServerError, msgServerError, "")
		return
	}
	securePanel(w.Header())
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = io.WriteString(w, strings.NewReplacer("CARDS", string(cards), "TYPED", typedHeader).Replace(shimScript)) // #nosec G705 -- a JSON list in our own script
}

// takesShim says that the answer to r is a page of the panel, which gets the
// script: a whole document, not a part of one that a script loads.
func takesShim(r *http.Request, resp *http.Response) bool {
	if r.Method != http.MethodGet || resp.StatusCode != http.StatusOK {
		return false
	}
	if d := r.Header.Values("Sec-Fetch-Dest"); len(d) != 1 || d[0] != "document" && d[0] != "iframe" && d[0] != "frame" {
		return false
	}
	// A download is saved as the card sent it.
	if d := resp.Header.Get("Content-Disposition"); d != "" {
		if v, _, err := mime.ParseMediaType(d); err != nil || v != "inline" {
			return false
		}
	}
	mt, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return err == nil && mt == "text/html" && !strings.HasPrefix(strings.ToLower(params["charset"]), "utf-16")
}

// noteDialed keeps the address that a request's connection of ps goes to.
func noteDialed(ctx context.Context, ps *session) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		if a, err := netip.ParseAddrPort(i.Conn.RemoteAddr().String()); err == nil {
			ip := a.Addr().Unmap().String()
			ps.dialed.Store(&ip)
		}
	}})
}

// maxPrologue bounds what is held back of a page to find the script's place.
const maxPrologue = 16 << 10

// shimmed is a page with the script in it. It passes the rest as it comes.
type shimmed struct {
	r     io.Reader
	gz    bool // r is packed, and unpacked from the first read on
	ready []byte
	done  bool
	err   error
}

func (p *shimmed) Read(b []byte) (int, error) {
	for !p.done {
		if p.gz {
			z, err := gzip.NewReader(p.r)
			if err != nil {
				return 0, errResponseCoding
			}
			p.r, p.gz = z, false
		}
		buf := make([]byte, 4<<10)
		n, err := p.r.Read(buf)
		p.ready, p.err = append(p.ready, buf[:n]...), err
		at, found := prologue(p.ready)
		if wide := bytes.HasPrefix(p.ready, []byte("\xff\xfe")) || bytes.HasPrefix(p.ready, []byte("\xfe\xff")); wide {
			p.done = true // UTF-16: the script would break it
		} else if found || err != nil || len(p.ready) > maxPrologue {
			p.ready = bytes.Join([][]byte{p.ready[:at], []byte(shimTag), p.ready[at:]}, nil)
			p.done = true
		}
	}
	if len(p.ready) > 0 {
		n := copy(b, p.ready)
		p.ready = p.ready[n:]
		return n, nil
	}
	if p.err != nil {
		return 0, p.err
	}
	return p.r.Read(b)
}

// prologue returns where the script goes in page: after the doctype,
// comments, <html> and <head>, so that it runs before any other script and
// the page keeps its mode. found is false while more of the page may move it.
func prologue(page []byte) (at int, found bool) {
	page = page[:min(len(page), maxPrologue)]
	if len(page) == 1 && page[0] >= 0xfe {
		return 0, false // half of a UTF-16 mark
	}
	bom := []byte("\xef\xbb\xbf")
	if len(page) < len(bom) && bytes.HasPrefix(bom, page) {
		return 0, false
	}
	at = len(page) - len(bytes.TrimPrefix(page, bom))
	for {
		rest := bytes.TrimLeft(page[at:], " \t\r\n\f")
		start := len(page) - len(rest)
		low := strings.ToLower(string(rest[:min(len(rest), 6)]))
		end := ">"
		switch {
		case strings.HasPrefix(low, "<!--"):
			end = "-->"
		case strings.HasPrefix(low, "<!d"), strings.HasPrefix(low, "<?"), tagIs(low, "<html"), tagIs(low, "<head"):
		case len(low) < 6 && (strings.HasPrefix("<!--", low) || strings.HasPrefix("<!d", low) ||
			strings.HasPrefix("<html", low) || strings.HasPrefix("<head", low)):
			return at, false
		default:
			return at, true
		}
		i := bytes.Index(rest, []byte(end))
		if i < 0 {
			return at, false
		}
		at = start + i + len(end)
	}
}

// tagIs says that low, six bytes in lower case, starts with the tag itself
// and not with a longer name, such as <header>.
func tagIs(low, tag string) bool {
	return len(low) == 6 && strings.HasPrefix(low, tag) && strings.ContainsRune(" \t\r\n\f>/", rune(low[5]))
}
