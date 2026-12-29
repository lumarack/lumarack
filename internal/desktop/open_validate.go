package desktop

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"

	"github.com/lumarack/lumarack/internal/update"
)

// checkBrowserURL accepts only an http URL with a host, the BMC redeem
// URLs (T8.D2 Decision 3).
func checkBrowserURL(u string) error {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" || p.Host == "" || p.User != nil {
		return errors.New("only http URLs are opened")
	}
	for _, r := range u {
		if r <= ' ' || r >= 0x7f || r == '\\' {
			return errors.New("only plain http URLs are opened")
		}
	}
	return nil
}

// checkReleaseURL accepts only a Lumarack release page (T8.D6 Decision 4).
func checkReleaseURL(u string) error {
	if !update.ValidReleaseURL(u) {
		return errors.New("only Lumarack release pages are opened")
	}
	return nil
}

// checkBMCURL accepts only the address of a management card itself, as
// Lumarack builds it from the stored endpoint (R0.19, T218): https, a host,
// perhaps a port, and nothing after it.
func checkBMCURL(u string) error {
	p, err := url.Parse(u)
	if err != nil || checkLinkURL(u) != nil || p.Scheme != "https" || p.Path != "/" || p.RawQuery != "" || p.ForceQuery ||
		p.Fragment != "" || p.Scheme+"://"+p.Host+"/" != u {
		return errors.New("only the https address of a BMC is opened")
	}
	return nil
}

// maxLink bounds a link opened from a terminal.
const maxLink = 2048

// checkLinkURL accepts an http or https URL with a host and no user
// information, in printable ASCII: a link a terminal showed, which the user
// confirmed (R0.10, T100). Nothing else reaches the system's opener, so no
// file, program or other protocol handler can be started from a host's
// output.
func checkLinkURL(u string) error {
	refused := errors.New("only plain http and https links are opened")
	if len(u) > maxLink {
		return refused
	}
	for _, r := range u {
		if r <= ' ' || r >= 0x7f || r == '\\' || r == '"' {
			return refused
		}
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Hostname() == "" || p.User != nil {
		return refused
	}
	return nil
}

// checkFolder accepts the absolute path of a folder that exists, and nothing
// a shell would run.
func checkFolder(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("only absolute folders are opened")
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return errors.New("the folder does not exist")
	}
	return nil
}
