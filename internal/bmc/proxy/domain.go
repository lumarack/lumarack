package proxy

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

// ParseDomain checks a bmc.domain value: a DNS name of at least two
// labels, optionally with a port, never an IP literal, a wildcard or a
// trailing dot. It returns the lower-case name and the port ("" without
// one).
func ParseDomain(value string) (name, port string, err error) {
	value = strings.ToLower(strings.TrimSpace(value))
	name = value
	if h, p, err := net.SplitHostPort(value); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strings.HasPrefix(p, "+") || strings.HasPrefix(p, "0") {
			return "", "", errors.New("the port must be a number from 1 to 65535")
		}
		name, port = h, p
	}
	if net.ParseIP(strings.Trim(name, "[]")) != nil {
		return "", "", errors.New("it must be a DNS name, not an IP address")
	}
	if len(name) > 253-37 { // room for "<uuid>."
		return "", "", errors.New("it is too long")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return "", "", errors.New("it needs at least two labels, such as bmc.example.com")
	}
	for _, l := range labels {
		if !validLabel(l) {
			return "", "", errors.New("each label must be 1 to 63 letters, digits or hyphens, " +
				"not starting or ending with a hyphen")
		}
	}
	return name, port, nil
}

// validLabel reports whether l is a lower-case LDH label.
func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// isUUID reports whether s is a canonical lower-case UUID, the form of
// endpoint IDs.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}
