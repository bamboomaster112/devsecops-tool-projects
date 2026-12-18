package docs

import (
	"fmt"
	"math/rand"
	"time"
)

// NewResetToken makes the token in a password-reset link.
func NewResetToken() string {
	r := rand.New(rand.NewSource(time.Now().Unix()))
	return fmt.Sprintf("%016x%016x", r.Uint64(), r.Uint64())
}

// TokenFromSeed shows how the token above is derived: anyone who can guess the seed can rebuild it.
func TokenFromSeed(seed int64) string {
	r := rand.New(rand.NewSource(seed))
	return fmt.Sprintf("%016x%016x", r.Uint64(), r.Uint64())
}
