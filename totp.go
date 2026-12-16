package twofactor

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

// The parameters of the codes the package generates and accepts. They are the
// defaults of RFC 6238 and the only ones every authenticator app supports, so
// they aren't configurable.
const (
	// Digits is the number of digits in a code.
	Digits = 6
	// Period is how long each code lasts.
	Period = 30 * time.Second
	// SecretBytes is the length of a generated secret before base32
	// encoding: 160 bits, as RFC 4226 recommends for HMAC-SHA1.
	SecretBytes = 20
)

// ErrInvalidSecret is returned for a secret that isn't base32 text.
var ErrInvalidSecret = errors.New("twofactor: the secret isn't valid base32")

var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a new random secret, base32 encoded without
// padding, as authenticator apps expect it.
func GenerateSecret() (string, error) {
	key := make([]byte, SecretBytes)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}

	return secretEncoding.EncodeToString(key), nil
}

// DecodeSecret returns the key that a base32 secret holds. It ignores case,
// spaces, and padding, which people add when they type a secret by hand.
func DecodeSecret(secret string) ([]byte, error) {
	normalized := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(secret))
	key, err := secretEncoding.DecodeString(normalized)
	if err != nil || len(key) == 0 {
		return nil, ErrInvalidSecret
	}

	return key, nil
}

// HOTP returns the RFC 4226 one-time password for key and counter, with the
// given number of digits (6 to 8), computed with HMAC-SHA1.
func HOTP(key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff

	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	code := []byte(strings.Repeat("0", digits))
	value %= mod
	for i := digits - 1; i >= 0; i-- {
		code[i] = byte('0' + value%10)
		value /= 10
	}

	return string(code)
}

// Timestep returns the RFC 6238 time step that t falls in: the number of
// whole periods since the Unix epoch.
func Timestep(t time.Time) int64 {
	return t.Unix() / int64(Period/time.Second)
}

// CodeAt returns the code for secret at time t, as an authenticator app
// shows it. Tests use it to compute the code a user would type.
func CodeAt(secret string, t time.Time) (string, error) {
	key, err := DecodeSecret(secret)
	if err != nil {
		return "", err
	}

	return HOTP(key, uint64(Timestep(t)), Digits), nil
}

// matchTimestep returns the time step within window steps of now whose code
// is code, and reports whether one matches. Steps at or before after are
// skipped, so a code can't be used twice; pass -1 to accept any step. Every
// step in the window is computed and compared in constant time, so the time
// taken doesn't reveal which step matched.
func matchTimestep(key []byte, code string, now time.Time, window int, after int64) (int64, bool) {
	code = normalizeCode(code)
	if len(code) != Digits {
		return 0, false
	}

	current := Timestep(now)
	matched, found := int64(0), false
	for offset := -int64(window); offset <= int64(window); offset++ {
		step := current + offset
		if step < 0 {
			continue
		}
		candidate := HOTP(key, uint64(step), Digits)
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 && step > after && !found {
			matched, found = step, true
		}
	}

	return matched, found
}

// normalizeCode removes the spaces and dashes people type in codes, such as
// "123 456".
func normalizeCode(code string) string {
	return strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code))
}
