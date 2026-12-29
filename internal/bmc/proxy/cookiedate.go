package proxy

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	dateTime  = regexp.MustCompile(`^(\d{1,2}):(\d{1,2}):(\d{1,2})(?:\D.*)?$`)
	dateDay   = regexp.MustCompile(`^(\d{1,2})(?:\D.*)?$`)
	dateYear  = regexp.MustCompile(`^(\d{2,4})(?:\D.*)?$`)
	dateMonth = "janfebmaraprmayjunjulaugsepoctnovdec"
)

// maxCookieDate bounds the text cookieDate reads.
const maxCookieDate = 128

// cookieDate reads a cookie's date as browsers do (RFC 6265, 5.1.1): its
// parts in any order and with nearly any separators. A Supermicro deletes
// cookies with "Thursday,01-Jan-1970 00:00:00 GMT", which Go does not read.
// It returns the zero time for what is no date.
func cookieDate(s string) time.Time {
	if len(s) > maxCookieDate {
		return time.Time{}
	}
	var clock []string
	var day, year int
	var month time.Month
	number := func(s string) int { n, _ := strconv.Atoi(s); return n } // at most four digits
	for _, t := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '\t' || r >= ' ' && r <= '/' || r >= ';' && r <= '@' || r >= '[' && r <= '`' || r >= '{' && r <= '~'
	}) {
		if m := dateTime.FindStringSubmatch(t); clock == nil && m != nil {
			clock = m[1:]
			continue
		}
		if m := dateDay.FindStringSubmatch(t); day == 0 && m != nil {
			day = number(m[1])
			continue
		}
		if month == 0 && len(t) >= 3 {
			if i := strings.Index(dateMonth, strings.ToLower(t[:3])); i >= 0 && i%3 == 0 {
				month = time.Month(i/3 + 1)
				continue
			}
		}
		if m := dateYear.FindStringSubmatch(t); year == 0 && m != nil {
			year = number(m[1])
			switch {
			case year < 70:
				year += 2000
			case year < 100:
				year += 1900
			}
		}
	}
	if clock == nil || day < 1 || day > 31 || month == 0 || year < 1601 {
		return time.Time{}
	}
	h, m, sec := number(clock[0]), number(clock[1]), number(clock[2])
	d := time.Date(year, month, day, h, m, sec, 0, time.UTC)
	if h > 23 || m > 59 || sec > 59 || d.Day() != day {
		return time.Time{}
	}
	return d
}
