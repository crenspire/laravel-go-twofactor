package twofactor

import (
	"crypto/rand"
	"fmt"
	"strings"
	"time"
)

// RecoveryCodeCount is how many recovery codes [Enable] and
// [RegenerateRecoveryCodes] generate.
const RecoveryCodeCount = 8

// OTPAuthURI returns the otpauth:// URI of a TOTP account, as authenticator
// apps read it from a QR code. Its label is issuer:account.
func OTPAuthURI(issuer, account, secret string) string {
	label := rawURLEncode(account)
	if issuer != "" {
		label = rawURLEncode(issuer) + ":" + label
	}
	uri := "otpauth://totp/" + label + "?secret=" + secret
	if issuer != "" {
		uri += "&issuer=" + rawURLEncode(issuer)
	}

	return uri + fmt.Sprintf("&algorithm=SHA1&digits=%d&period=%d", Digits, int(Period/time.Second))
}

// rawURLEncode percent-encodes every byte except unreserved characters, as
// RFC 3986 and PHP's rawurlencode do, so spaces become %20.
func rawURLEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}

	return b.String()
}

// GenerateRecoveryCodes returns [RecoveryCodeCount] new random recovery
// codes, such as "f3kq7m2zxa-p4ub6wn5rc".
func GenerateRecoveryCodes() []string {
	codes := make([]string, RecoveryCodeCount)
	for i := range codes {
		text := strings.ToLower(rand.Text())
		codes[i] = text[:10] + "-" + text[10:20]
	}

	return codes
}
