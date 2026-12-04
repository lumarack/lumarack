package discovery

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// MaxText bounds every string a device supplies (T5.3 Decision 5).
const MaxText = 64

// Evidence is what the probes of one address saw (T5.3 Decision 1). The
// prober fills it with bounded, cleaned text; Fingerprint cleans it again.
// It holds no raw bytes, header list, cookie or body.
type Evidence struct {
	// Open lists the TCP ports that accepted a connection.
	Open      []int
	SSHBanner string
	// HTTPS is the answer on 443 to GET /, HTTP the one on 80.
	HTTPS, HTTP *HTTPAnswer
	Redfish     *RedfishRoot
	// IPMI is "1.5", "2.0" or "yes" (an RMCP answer of another shape),
	// or "" for no answer.
	IPMI string
	TLS  *TLSInfo
}

// HTTPAnswer is one HTTP answer: its status, Server header and title.
type HTTPAnswer struct {
	Status int    `json:"status"`
	Server string `json:"server,omitempty"`
	Title  string `json:"title,omitempty"`
}

// RedfishRoot holds the fields read from an unauthenticated service root.
// OEM holds at most 16 of its Oem keys, never their values.
type RedfishRoot struct {
	Vendor         string   `json:"vendor,omitempty"`
	Product        string   `json:"product,omitempty"`
	RedfishVersion string   `json:"redfish_version"`
	OEM            []string `json:"oem,omitempty"`
}

// TLSInfo describes the certificate seen on 443, for display only: it is
// never a pin (T5.3 Decision 2).
type TLSInfo struct {
	Fingerprint string `json:"fingerprint"`
	KeyType     string `json:"key_type"`
	Version     string `json:"version"`
	Legacy      bool   `json:"legacy,omitempty"`
}

// Device types and vendors. Both come from these lists only, never from
// device text.
const (
	TypeBMC     = "bmc"
	TypeHTTPS   = "https"
	TypeSSH     = "ssh"
	TypeUnknown = "unknown"

	VendorDell       = "dell"
	VendorHPE        = "hpe"
	VendorSupermicro = "supermicro"
	VendorRedfish    = "redfish" // a Redfish BMC of another vendor
)

// Suggestion is the endpoint a one-click add would create. Driver is one
// of inventory.BMCDrivers; "" means detect. It is a suggestion only: the
// T4.4a Detect still decides behind the confirmed pin (T48).
type Suggestion struct {
	Kind   string `json:"kind"`
	Port   int    `json:"port"`
	Driver string `json:"driver"`
}

// Row is one answering address in a scan's results.
type Row struct {
	Address   string       `json:"address"`
	Type      string       `json:"type"`
	Vendor    string       `json:"vendor,omitempty"`
	Ports     []int        `json:"ports,omitempty"`
	SSHBanner string       `json:"ssh_banner,omitempty"`
	HTTPS     *HTTPAnswer  `json:"https,omitempty"`
	HTTP      *HTTPAnswer  `json:"http,omitempty"`
	Redfish   *RedfishRoot `json:"redfish,omitempty"`
	IPMI      string       `json:"ipmi,omitempty"`
	TLS       *TLSInfo     `json:"tls,omitempty"`
	Suggest   *Suggestion  `json:"suggest,omitempty"`
}

var (
	sigDell       = regexp.MustCompile(`(?i)idrac|integrated dell remote access`)
	sigHPE        = regexp.MustCompile(`(?i)\bilo\b|integrated lights-out`)
	sigSupermicro = regexp.MustCompile(`(?i)supermicro|\baten\b`)
	sigBMC        = regexp.MustCompile(`(?i)megarac`)
	ipmiVersions  = []string{"1.5", "2.0", "yes"}
)

var drivers = map[string]string{VendorDell: "idrac", VendorHPE: "ilo", VendorSupermicro: "supermicro",
	VendorRedfish: "redfish"}

// Fingerprint classifies one address's evidence (T5.3 Decision 5). It
// reports false when nothing answered.
func Fingerprint(addr netip.Addr, ev Evidence) (Row, bool) {
	r := Row{Address: addr.String(), SSHBanner: Clean(ev.SSHBanner), HTTPS: cleanHTTP(ev.HTTPS),
		HTTP: cleanHTTP(ev.HTTP), TLS: cleanTLS(ev.TLS)}
	for _, p := range ev.Open {
		if (p == 22 || p == 80 || p == 443) && !slices.Contains(r.Ports, p) {
			r.Ports = append(r.Ports, p)
		}
	}
	slices.Sort(r.Ports)
	if slices.Contains(ipmiVersions, ev.IPMI) {
		r.IPMI = ev.IPMI
		r.Ports = append(r.Ports, 623)
	}
	if ev.Redfish != nil && ev.Redfish.RedfishVersion != "" {
		r.Redfish = cleanRoot(ev.Redfish)
	}
	if len(r.Ports) == 0 && r.Redfish == nil && r.HTTPS == nil && r.HTTP == nil && r.SSHBanner == "" {
		return Row{}, false
	}
	sig := signature(r.HTTPS, r.HTTP)
	switch {
	case r.Redfish != nil:
		r.Type, r.Vendor = TypeBMC, redfishVendor(r.Redfish)
		r.Suggest = &Suggestion{Kind: "bmc", Port: 443, Driver: drivers[r.Vendor]}
	case r.IPMI != "" || sig != "":
		r.Type, r.Vendor = TypeBMC, sig
		if r.Vendor == VendorRedfish {
			r.Vendor = "" // a MegaRAC signature names no vendor
		}
		r.Suggest = &Suggestion{Kind: "bmc", Port: 443, Driver: drivers[r.Vendor]}
	case r.HTTPS != nil:
		r.Type = TypeHTTPS
		r.Suggest = &Suggestion{Kind: "https", Port: 443}
	case r.HTTP != nil:
		r.Type = TypeHTTPS // plain HTTP only: informational, nothing to add
	case r.SSHBanner != "":
		r.Type = TypeSSH
		r.Suggest = &Suggestion{Kind: "ssh", Port: 22}
	default:
		r.Type = TypeUnknown
	}
	return r, true
}

// redfishVendor maps a service root to a vendor: its Vendor field, else
// its Oem keys, else VendorRedfish.
func redfishVendor(root *RedfishRoot) string {
	v := strings.ToLower(root.Vendor)
	switch {
	case strings.Contains(v, "dell"):
		return VendorDell
	case v == "hpe" || v == "hp" || strings.Contains(v, "hewlett"):
		return VendorHPE
	case strings.Contains(v, "supermicro"):
		return VendorSupermicro
	case v != "":
		return VendorRedfish
	}
	for _, k := range root.OEM {
		switch strings.ToLower(k) {
		case "dell":
			return VendorDell
		case "hpe", "hp":
			return VendorHPE
		case "supermicro":
			return VendorSupermicro
		}
	}
	return VendorRedfish
}

// signature matches the HTTP titles and Server headers against known BMC
// panels. MegaRAC answers VendorRedfish, meaning "a BMC, vendor unknown".
func signature(answers ...*HTTPAnswer) string {
	for _, a := range answers {
		if a == nil {
			continue
		}
		s := a.Title + " " + a.Server
		switch {
		case sigDell.MatchString(s):
			return VendorDell
		case sigHPE.MatchString(s):
			return VendorHPE
		case sigSupermicro.MatchString(s):
			return VendorSupermicro
		case sigBMC.MatchString(s):
			return VendorRedfish
		}
	}
	return ""
}

func cleanHTTP(a *HTTPAnswer) *HTTPAnswer {
	if a == nil || a.Status < 100 || a.Status > 999 {
		return nil
	}
	return &HTTPAnswer{Status: a.Status, Server: Clean(a.Server), Title: Clean(a.Title)}
}

func cleanTLS(t *TLSInfo) *TLSInfo {
	if t == nil {
		return nil
	}
	return &TLSInfo{Fingerprint: Clean(t.Fingerprint), KeyType: Clean(t.KeyType), Version: Clean(t.Version),
		Legacy: t.Legacy}
}

func cleanRoot(root *RedfishRoot) *RedfishRoot {
	out := &RedfishRoot{Vendor: Clean(root.Vendor), Product: Clean(root.Product),
		RedfishVersion: Clean(root.RedfishVersion)}
	for _, k := range root.OEM {
		if len(out.OEM) == 16 {
			break
		}
		out.OEM = append(out.OEM, Clean(k))
	}
	return out
}

// Clean returns s cut to MaxText bytes of printable ASCII, with every
// other byte replaced by '?' and surrounding spaces trimmed (T21, T30).
func Clean(s string) string {
	b := make([]byte, 0, min(len(s), MaxText))
	for i := 0; i < len(s) && len(b) < MaxText; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		b = append(b, c)
	}
	return strings.TrimSpace(string(b))
}
