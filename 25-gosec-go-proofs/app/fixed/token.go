package docs

import (
	"crypto/rand"
	"fmt"
	mrand "math/rand"
)

// NewResetToken makes the token in a password-reset link from the operating system's CSPRNG.
// crypto/rand.Text (Go 1.24) returns 26 base32 characters, about 128 bits of randomness.
func NewResetToken() string {
	return rand.Text()
}

// TokenFromSeed is kept so the proof can try the same attack; the real token no longer depends on it.
func TokenFromSeed(seed int64) string {
	r := mrand.New(mrand.NewSource(seed)) // #nosec G404 -- only used by the proof to show the attack fails
	return fmt.Sprintf("%016x%016x", r.Uint64(), r.Uint64())
}
