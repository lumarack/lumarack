package auth

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	t.Parallel()
	encoded := hashPassword([]byte("correct horse battery"), testCost)
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("hash = %q, want PHC argon2id format", encoded)
	}
	h, err := parseHash(encoded, testCost)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !h.verify([]byte("correct horse battery")) {
		t.Fatal("correct password does not verify")
	}
	if h.verify([]byte("correct horse batterY")) {
		t.Fatal("wrong password verifies")
	}
	if strings.Contains(encoded, "correct horse") {
		t.Fatal("hash contains the password")
	}
}

func TestParseHashRejects(t *testing.T) {
	t.Parallel()
	good := hashPassword([]byte("password-1234"), defaultCost)
	parts := strings.Split(good, "$")
	salt, key := parts[4], parts[5]
	phc := func(alg, v, params, salt, key string) string {
		return strings.Join([]string{"", alg, v, params, salt, key}, "$")
	}

	tests := map[string]string{
		"empty":          "",
		"bcrypt":         "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
		"argon2i":        phc("argon2i", "v=19", "m=65536,t=3,p=2", salt, key),
		"old version":    phc("argon2id", "v=16", "m=65536,t=3,p=2", salt, key),
		"weak time":      phc("argon2id", "v=19", "m=65536,t=1,p=2", salt, key),
		"weak memory":    phc("argon2id", "v=19", "m=1024,t=3,p=2", salt, key),
		"huge memory":    phc("argon2id", "v=19", fmt.Sprintf("m=%d,t=3,p=2", maxCost.MemoryKiB+1), salt, key),
		"huge time":      phc("argon2id", "v=19", "m=65536,t=11,p=2", salt, key),
		"short salt":     phc("argon2id", "v=19", "m=65536,t=3,p=2", "c2FsdA", key),
		"short key":      phc("argon2id", "v=19", "m=65536,t=3,p=2", salt, "a2V5"),
		"bad base64":     phc("argon2id", "v=19", "m=65536,t=3,p=2", "!!!", key),
		"missing fields": "$argon2id$v=19$m=65536,t=3,p=2$" + salt,
		"garbage params": phc("argon2id", "v=19", "x", salt, key),
	}
	for name, encoded := range tests {
		if _, err := parseHash(encoded, minCost); !errors.Is(err, errInvalidHash) {
			t.Errorf("%s: err = %v, want errInvalidHash", name, err)
		}
	}
	if _, err := parseHash(good, minCost); err != nil {
		t.Fatalf("default hash rejected: %v", err)
	}
}

func TestDefaultCostWithinBounds(t *testing.T) {
	t.Parallel()
	if defaultCost.Time < minCost.Time || defaultCost.MemoryKiB < minCost.MemoryKiB || defaultCost.Threads < minCost.Threads ||
		defaultCost.Time > maxCost.Time || defaultCost.MemoryKiB > maxCost.MemoryKiB || defaultCost.Threads > maxCost.Threads {
		t.Fatal("default cost is outside the accepted bounds")
	}
}
