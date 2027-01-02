package controlplane_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/databasemigration"
)

func TestCanonicalProviderGrantCipherBoundary(t *testing.T) {
	databaseURL := "sqlite://" + filepath.Join(t.TempDir(), "provider-grants.db")
	if err := databasemigration.Migrate(context.Background(), databaseURL, ""); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	store, err := controlplane.Open(context.Background(), databaseURL, key)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	binding := `["account_erasure","tenant-a","operation-a","apple"]`
	grant := []byte(`{"subject":"private-parent","audience":"com.example.ios","refresh_token":"private-refresh"}`)
	ciphertext, err := store.SealProviderGrant(binding, grant)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, []byte("private-parent")) || bytes.Contains(ciphertext, []byte("private-refresh")) {
		t.Fatal("provider grant was not encrypted")
	}
	recovered, err := store.OpenProviderGrant(binding, ciphertext)
	if err != nil || !bytes.Equal(recovered, grant) {
		t.Fatalf("exact provider binding: %s %v", recovered, err)
	}
	for _, other := range []string{`["account_erasure","tenant-b","operation-a","apple"]`, `["account_erasure","tenant-a","operation-b","apple"]`, `["account_erasure","tenant-a","operation-a","github"]`} {
		if _, err := store.OpenProviderGrant(other, ciphertext); err == nil {
			t.Fatalf("provider ciphertext accepted foreign binding %s", other)
		}
	}
	other, err := controlplane.OpenExisting(context.Background(), databaseURL, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.OpenProviderGrant(binding, ciphertext); err == nil {
		t.Fatal("provider ciphertext accepted another canonical key")
	}

	// A client receives an authorization code, so the code must not identify the server key.
	codeBinding := `["apple_android_code","tenant-a","com.example.app:/apple","challenge"]`
	code, err := store.SealAuthorizationCode(codeBinding, []byte("private-account"))
	if err != nil {
		t.Fatal(err)
	}
	keyDigest := sha256.Sum256(bytes.Repeat([]byte{7}, 32))
	for _, private := range [][]byte{[]byte("private-account"), keyDigest[:], []byte(hex.EncodeToString(keyDigest[:])), []byte("key_id")} {
		if bytes.Contains(code, private) {
			t.Fatalf("authorization code disclosed %q", private)
		}
	}
	opened, err := store.OpenAuthorizationCode(codeBinding, code)
	if err != nil || string(opened) != "private-account" {
		t.Fatalf("authorization code = %q %v", opened, err)
	}
	if _, err := store.OpenAuthorizationCode(`["apple_android_code","tenant-b","com.example.app:/apple","challenge"]`, code); err == nil {
		t.Fatal("authorization code accepted a foreign binding")
	}
	if _, err := other.OpenAuthorizationCode(codeBinding, code); err == nil {
		t.Fatal("authorization code accepted another canonical key")
	}
	if _, err := store.OpenProviderGrant(codeBinding, code); err == nil {
		t.Fatal("authorization code opened as a stored provider grant")
	}
}
