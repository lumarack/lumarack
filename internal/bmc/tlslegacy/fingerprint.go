package tlslegacy

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// MinRSABits is the smallest RSA key accepted, as for SSH host keys.
const MinRSABits = 2048

// Fingerprint is the pin of cert: SHA-256 of its DER SubjectPublicKeyInfo,
// written "SHA256:<base64 without padding>". TLS proves possession of the
// key, not of the certificate, so a re-issued certificate with the same key
// keeps its fingerprint.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// samePin reports in constant time whether two fingerprints are equal.
func samePin(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// CertInfo describes a certificate for an admin to compare. Only
// Fingerprint is ever compared; the rest is for display.
type CertInfo struct {
	Fingerprint string
	// CertSHA256 is the certificate's own SHA-256 in colon-separated hex,
	// as browsers and openssl show it.
	CertSHA256 string
	Subject    string
	Issuer     string
	Serial     string
	NotBefore  time.Time
	NotAfter   time.Time
	// KeyType is "RSA 2048", "ECDSA P-256", "Ed25519" and so on.
	KeyType string
}

// Describe returns cert's details.
func Describe(cert *x509.Certificate) CertInfo {
	sum := sha256.Sum256(cert.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	pairs := make([]string, 0, len(sum))
	for i := 0; i < len(h); i += 2 {
		pairs = append(pairs, h[i:i+2])
	}
	return CertInfo{
		Fingerprint: Fingerprint(cert),
		CertSHA256:  strings.Join(pairs, ":"),
		Subject:     cert.Subject.String(),
		Issuer:      cert.Issuer.String(),
		Serial:      cert.SerialNumber.String(),
		NotBefore:   cert.NotBefore.UTC(),
		NotAfter:    cert.NotAfter.UTC(),
		KeyType:     keyType(cert),
	}
}

// keyType names cert's public key, or "unsupported".
func keyType(cert *x509.Certificate) string {
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA " + strconv.Itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "unsupported"
}

// checkKey refuses keys other than RSA of at least MinRSABits, ECDSA on
// P-256, P-384 or P-521, and Ed25519.
func checkKey(cert *x509.Certificate) error {
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() >= MinRSABits {
			return nil
		}
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		}
	case ed25519.PublicKey:
		return nil
	}
	return ErrKeyType
}
