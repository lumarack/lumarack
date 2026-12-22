package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 HMAC-SHA1 for authenticator apps, approved for TOTP only (T1.8 Decision 1)
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// RFC 6238 parameters (T1.8 Decision 1): what authenticator apps expect.
const (
	totpSecretSize = 20
	totpDigits     = 6
	totpPeriod     = 30 // seconds
	// totpDrift is the clock drift accepted either way, in steps.
	totpDrift = 1
)

// Recovery codes: recoveryCodeCount codes of 80 random bits.
const (
	recoveryCodeCount = 10
	recoveryCodeSize  = 10 // bytes, 16 base32 characters
	recoveryCodeLen   = 16
)

// totpEncoding is the base32 of otpauth URIs: no padding.
var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// hotp is the RFC 4226 code of counter.
func hotp(secret []byte, counter uint64, digits int) string {
	mac := hmac.New(sha1.New, secret)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, value%mod)
}

// totpStep is the RFC 6238 time step of t.
func totpStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// matchTOTP returns the step within totpDrift of now whose code is code and
// that is newer than lastStep. Every candidate is computed and compared in
// constant time, whichever matches.
func matchTOTP(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	current := totpStep(now)
	var found int64
	ok := false
	for step := current - totpDrift; step <= current+totpDrift; step++ {
		if step < 0 {
			continue
		}
		match := subtle.ConstantTimeCompare([]byte(hotp(secret, uint64(step), totpDigits)), []byte(code)) == 1
		if match && step > lastStep && !ok {
			found, ok = step, true
		}
	}
	return found, ok
}

// isTOTPCode reports whether code has the form of a TOTP code.
func isTOTPCode(code string) bool {
	if len(code) != totpDigits {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// normalizeRecoveryCode returns code without dashes and spaces in upper
// case, and whether it has the form of a recovery code.
func normalizeRecoveryCode(code string) (string, bool) {
	if len(code) > 2*recoveryCodeLen {
		return "", false
	}
	c := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	if len(c) != recoveryCodeLen {
		return "", false
	}
	if _, err := totpEncoding.DecodeString(c); err != nil {
		return "", false
	}
	return c, true
}

// recoveryHash is the stored form of a normalized recovery code of userID.
// The code has 80 random bits, so a fast hash is enough.
func recoveryHash(userID, code string) string {
	sum := sha256.Sum256([]byte("lumarack/totp/recovery/v1\x00" + userID + "\x00" + code))
	return hex.EncodeToString(sum[:])
}

// newRecoveryCodes returns fresh codes as shown to the user (grouped) and
// their hashes.
func newRecoveryCodes(userID string) (codes, hashes []string) {
	for range recoveryCodeCount {
		raw := make([]byte, recoveryCodeSize)
		_, _ = rand.Read(raw)
		c := totpEncoding.EncodeToString(raw)
		codes = append(codes, c[0:4]+"-"+c[4:8]+"-"+c[8:12]+"-"+c[12:16])
		hashes = append(hashes, recoveryHash(userID, c))
	}
	return codes, hashes
}

// totpIssuer names this application in authenticator apps.
const totpIssuer = "Lumarack"

// totpURI is the otpauth URI of secret for username.
func totpURI(username, secret string) string {
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", totpIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + totpIssuer + ":" + username, RawQuery: q.Encode()}
	return u.String()
}
