package passwordhash

import (
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHashRetainsExactPassword(t *testing.T) {
	prefix := " " + strings.Repeat("界", 32)
	password := prefix + "e\u0301 "
	hash, err := Hash(password)
	if err != nil || !Valid(hash) || !strings.HasPrefix(hash, argonPrefix) {
		t.Fatalf("create Argon2id credential: %v", err)
	}
	second, err := Hash(password)
	if err != nil || second == hash {
		t.Fatalf("each hash requires a fresh salt: %v", err)
	}
	if err := Compare([]byte(hash), []byte(password)); err != nil {
		t.Fatalf("exact password failed: %v", err)
	}
	for _, changed := range []string{prefix + "é ", strings.TrimSpace(password)} {
		if Compare([]byte(hash), []byte(changed)) == nil {
			t.Fatal("a different password matched")
		}
	}
	if _, err := Hash(""); err == nil {
		t.Fatal("accepted an empty value")
	}
}

func TestBcryptCredentialRetainsItsExactByteBoundary(t *testing.T) {
	password := strings.Repeat("x", bcryptMaxBytes)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil || !Valid(string(hash)) {
		t.Fatalf("create bcrypt credential: %v", err)
	}
	if err := Compare(hash, []byte(password)); err != nil {
		t.Fatalf("bcrypt credential failed: %v", err)
	}
	if Compare(hash, []byte(password+"y")) == nil || Compare(nil, []byte(password)) == nil {
		t.Fatal("an overlong or unknown credential matched")
	}
}

func TestRejectsUnsupportedArgonEncoding(t *testing.T) {
	hash, err := Hash("x")
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		strings.Replace(hash, "m=19456", "m=4294967295", 1),
		strings.Replace(hash, "v=19", "v=16", 1),
		hash[:len(hash)-1],
		hash + "$",
	} {
		if Valid(invalid) {
			t.Fatal("accepted an unsupported hash")
		}
	}
}
