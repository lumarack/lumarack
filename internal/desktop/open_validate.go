package desktop

import (
	"errors"
	"net/url"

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
