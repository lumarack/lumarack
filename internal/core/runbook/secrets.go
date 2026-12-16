package runbook

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ErrSecret means a text looks like it holds a secret. Runbooks and their
// files are stored in plaintext, read by every member with view and
// audited by hash only; this check is a guard against mistakes, not a
// boundary (T10.2 Decision 3).
var ErrSecret = errors.New("the text looks like it holds a secret")

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`),
	// password=, passwd=, token= (also with a colon, and in a flag such as
	// --password=x) followed by a value that is not a variable.
	regexp.MustCompile(`(?i)\b(password|passwd|token|secret|api[_-]?key)["']?\s*[=:]\s*["']?[^\s"'$]`),
	regexp.MustCompile(`(?i)--(password|passwd|token|secret)\s+[^\s$-]`),
	regexp.MustCompile(`\b(AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`(?i)\bauthorization["']?\s*:\s*\S`),
}

// checkSecrets returns a *ParseError that matches ErrSecret, with the
// 1-based line of the first match, if text looks like it holds a secret. It
// never includes the text.
func checkSecrets(text string) error {
	for _, re := range secretPatterns {
		if loc := re.FindStringIndex(text); loc != nil {
			return &ParseError{Line: 1 + strings.Count(text[:loc[0]], "\n"), Column: 1, Reason: ErrSecret.Error(), Secret: true}
		}
	}
	return nil
}

// CheckBodySecrets refuses a runbook's YAML text that looks like it holds
// a secret. The error is a *ParseError with a constant Reason.
func CheckBodySecrets(body string) error { return checkSecrets(body) }

// CheckFileSecrets is CheckBodySecrets for an attached file. A file that
// is not UTF-8 text (it holds a NUL or invalid bytes) is binary and is not
// searched.
func CheckFileSecrets(content []byte) error {
	if !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
		// Binary: still look for a PEM private key.
		if bytes.Contains(content, []byte("-----BEGIN")) && bytes.Contains(content, []byte("PRIVATE KEY")) {
			return &ParseError{Line: 1, Column: 1, Reason: ErrSecret.Error(), Secret: true}
		}
		return nil
	}
	return checkSecrets(string(content))
}

// CheckSpecSecrets runs the guard over the decoded text of a spec, so that
// a secret written with YAML escapes or folded lines is still found.
func CheckSpecSecrets(s Spec) error {
	var b strings.Builder
	add := func(v string) { b.WriteString(v); b.WriteByte('\n') }
	add(s.Name)
	add(s.Description)
	for _, st := range s.Steps {
		add(st.Name)
		add(st.Run)
		if st.Copy != nil {
			add(st.Copy.Dest)
		}
	}
	return checkSecrets(b.String())
}
