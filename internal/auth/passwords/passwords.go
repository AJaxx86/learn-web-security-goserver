package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const MaxLength = 128

const (
	argon2idMemoryKiB   = 19 * 1024
	argon2idIterations  = 2
	argon2idParallelism = 1
	argon2idKeyLength   = 32
)


func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must be at most %d characters", MaxLength)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	derivedKey := argon2.IDKey([]byte(password), salt, argon2idIterations, argon2idMemoryKiB, argon2idParallelism, argon2idKeyLength)
	return encodeArgon2idHash(argon2idHash{
		version:     argon2.Version,
		memoryKiB:   argon2idMemoryKiB,
		iterations:  argon2idIterations,
		parallelism: argon2idParallelism,
		salt:        salt,
		derivedKey:  derivedKey,
	}), nil
}

func Verify(password, encodedHash string) bool {
	if utf8.RuneCountInString(password) > MaxLength {
		return false
	}

	if strings.HasPrefix(encodedHash, "$argon2id$") {
		parsed, ok := parseArgon2idHash(encodedHash)
		if !ok || parsed.version != argon2.Version {
			return false
		}
		candidateKey := argon2.IDKey(
			[]byte(password),
			parsed.salt,
			parsed.iterations,
			parsed.memoryKiB,
			parsed.parallelism,
			uint32(len(parsed.derivedKey)),
		)
		return subtle.ConstantTimeCompare(candidateKey, parsed.derivedKey) == 1
	}

	expectedHash, ok := decodeLegacyHash(encodedHash)
	if !ok {
		return false
	}
	candidateHash := sha256.Sum256([]byte(password))
	return subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 1
}

func NeedsRehash(encodedHash string) bool {
	if _, ok := decodeLegacyHash(encodedHash); ok {
		return true
	}
	parsed, ok := parseArgon2idHash(encodedHash)
	if !ok {
		return false
	}
	if parsed.iterations != argon2idIterations ||
	parsed.memoryKiB != argon2idMemoryKiB ||
	parsed.parallelism != argon2idParallelism ||
	len(parsed.derivedKey) != argon2idKeyLength ||
	parsed.version != argon2.Version {
		return true
	}
	return false
}
