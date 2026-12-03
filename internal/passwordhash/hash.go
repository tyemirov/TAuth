// Package passwordhash stores and verifies exact, nonempty password values.
package passwordhash

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	argonMemoryKiB   = 19 * 1024
	argonPasses      = 2
	argonParallelism = 1
	argonSaltBytes   = 16
	argonKeyBytes    = 32
	argonPrefix      = "$argon2id$v=19$m=19456,t=2,p=1$"
	bcryptMaxBytes   = 72
	dummyBcryptHash  = "$2a$10$7EqJtq98hPqEX7fNZaFWoOhiG6MQT2Vjex6Dh2M1ngqRh5JalXH1V6"
)

var (
	errMismatch = errors.New("password_hash.mismatch")
	encodedPart = base64.RawStdEncoding.Strict()
)

// Hash creates an Argon2id hash with an independently generated salt.
func Hash(password string) (string, error) {
	if password == "" {
		return "", errors.New("password_hash.empty")
	}
	var salt [argonSaltBytes]byte
	rand.Read(salt[:])
	digest := deriveArgon2([]byte(password), salt[:])
	return argonPrefix + encodedPart.EncodeToString(salt[:]) + "$" + encodedPart.EncodeToString(digest), nil
}

// Valid reports whether an encoded credential uses a supported format.
func Valid(hash string) bool {
	_, _, argon := decodeArgon2([]byte(hash))
	return argon || validBcrypt([]byte(hash))
}

// Compare verifies the exact password. Pass a nil hash to mask a missing account.
func Compare(hash, password []byte) error {
	if salt, digest, valid := decodeArgon2(hash); valid {
		if subtle.ConstantTimeCompare(deriveArgon2(password, salt), digest) == 1 && len(password) != 0 {
			return nil
		}
		compareDummyBcrypt()
		return errMismatch
	}
	if len(password) != 0 && len(password) <= bcryptMaxBytes && validBcrypt(hash) {
		if bcrypt.CompareHashAndPassword(hash, password) == nil {
			return nil
		}
	} else {
		compareDummyBcrypt()
	}
	// Failed lookups run both derivations whether the account uses bcrypt or Argon2id.
	var salt [argonSaltBytes]byte
	deriveArgon2(password, salt[:])
	return errMismatch
}

func deriveArgon2(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, argonPasses, argonMemoryKiB, argonParallelism, argonKeyBytes)
}

func decodeArgon2(hash []byte) (salt, digest []byte, valid bool) {
	payload, hasPrefix := bytes.CutPrefix(hash, []byte(argonPrefix))
	if !hasPrefix {
		return nil, nil, false
	}
	saltValue, digestValue, hasSeparator := bytes.Cut(payload, []byte("$"))
	if !hasSeparator || len(saltValue) != encodedPart.EncodedLen(argonSaltBytes) || len(digestValue) != encodedPart.EncodedLen(argonKeyBytes) {
		return nil, nil, false
	}
	var decodedSalt [argonSaltBytes]byte
	var decodedDigest [argonKeyBytes]byte
	saltSize, saltErr := encodedPart.Decode(decodedSalt[:], saltValue)
	digestSize, digestErr := encodedPart.Decode(decodedDigest[:], digestValue)
	if saltErr != nil || digestErr != nil || saltSize != len(decodedSalt) || digestSize != len(decodedDigest) {
		return nil, nil, false
	}
	return decodedSalt[:], decodedDigest[:], true
}

func validBcrypt(hash []byte) bool {
	_, err := bcrypt.Cost(hash)
	return err == nil
}

func compareDummyBcrypt() {
	_ = bcrypt.CompareHashAndPassword([]byte(dummyBcryptHash), []byte("dummy-password"))
}
