package twofactor_test

import (
	"encoding/base32"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/crenspire/laravel-go-twofactor"
)

// The test vectors of RFC 6238, appendix B, for HMAC-SHA1 with the 20-byte
// ASCII key "12345678901234567890" and 8-digit codes.
func TestTheRFC6238TestVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	vectors := []struct {
		unix int64
		step int64
		code string
	}{
		{59, 0x1, "94287082"},
		{1111111109, 0x23523EC, "07081804"},
		{1111111111, 0x23523ED, "14050471"},
		{1234567890, 0x273EF07, "89005924"},
		{2000000000, 0x3F940AA, "69279037"},
		{20000000000, 0x27BC86AA, "65353130"},
	}

	for _, v := range vectors {
		at := time.Unix(v.unix, 0).UTC()
		if step := twofactor.Timestep(at); step != v.step {
			t.Errorf("Timestep(%d) = %#x, want %#x", v.unix, step, v.step)
		}
		if got := twofactor.HOTP(key, uint64(twofactor.Timestep(at)), 8); got != v.code {
			t.Errorf("the code at %d is %s, want %s", v.unix, got, v.code)
		}
	}
}

// The test vectors of RFC 4226, appendix D, which the 6-digit codes of
// authenticator apps truncate the same way.
func TestTheRFC4226TestVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	codes := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}

	for counter, want := range codes {
		if got := twofactor.HOTP(key, uint64(counter), 6); got != want {
			t.Errorf("HOTP(%d) = %s, want %s", counter, got, want)
		}
	}
}

func TestCodeAtDecodesTheBase32Secret(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))

	// The last six digits of the RFC 6238 vector at 59 seconds.
	for _, s := range []string{secret, strings.ToLower(secret), strings.TrimRight(secret, "=")} {
		got, err := twofactor.CodeAt(s, time.Unix(59, 0))
		if err != nil {
			t.Fatal(err)
		}
		if got != "287082" {
			t.Errorf("CodeAt(%q) = %s, want 287082", s, got)
		}
	}

	if _, err := twofactor.CodeAt("not base32!", time.Unix(59, 0)); !errors.Is(err, twofactor.ErrInvalidSecret) {
		t.Errorf("got %v, want ErrInvalidSecret", err)
	}
}

func TestGeneratedSecretsAre160BitBase32(t *testing.T) {
	a, err := twofactor.GenerateSecret()
	must(t, err)
	b, err := twofactor.GenerateSecret()
	must(t, err)

	if len(a) != 32 || a == b {
		t.Fatalf("got %q and %q, want two different 32-character secrets", a, b)
	}
	key, err := twofactor.DecodeSecret(a)
	must(t, err)
	if len(key) != twofactor.SecretBytes {
		t.Fatalf("the secret holds %d bytes, want %d", len(key), twofactor.SecretBytes)
	}
}

func TestRecoveryCodesAreEightRandomCodes(t *testing.T) {
	codes := twofactor.GenerateRecoveryCodes()

	if len(codes) != 8 {
		t.Fatalf("got %d codes, want 8", len(codes))
	}
	seen := map[string]bool{}
	for _, code := range codes {
		if len(code) != 21 || code[10] != '-' || strings.ToLower(code) != code || seen[code] {
			t.Fatalf("got the code %q in %v", code, codes)
		}
		seen[code] = true
	}
}

func TestTheOTPAuthURIEncodesItsLabelAsAuthenticatorAppsExpect(t *testing.T) {
	got := twofactor.OTPAuthURI("Acme Inc", "taylor@example.com", "JBSWY3DPEHPK3PXP")
	want := "otpauth://totp/Acme%20Inc:taylor%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Inc&algorithm=SHA1&digits=6&period=30"

	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestQRCodesAreSVGImagesWithAQuietZone(t *testing.T) {
	svg, err := twofactor.QRCodeSVG("hello", 192)
	must(t, err)

	// "hello" fits a version 1 symbol, 21 modules wide, plus 4 on each side.
	for _, part := range []string{`<svg xmlns="http://www.w3.org/2000/svg"`, `width="192"`, `viewBox="0 0 29 29"`, `<path fill="#000000" d="M4 4h1v1h-1z`} {
		if !strings.Contains(svg, part) {
			t.Errorf("the SVG doesn't contain %s:\n%s", part, svg)
		}
	}

	uri := twofactor.OTPAuthURI("Acme", "taylor@example.com", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
	svg, err = twofactor.QRCodeSVG(uri, 192)
	must(t, err)
	// The URI is 126 bytes, which needs version 8 at level M: 49 modules,
	// plus 4 on each side.
	if !strings.Contains(svg, `viewBox="0 0 57 57"`) {
		t.Errorf("got %.120s..., want a version 8 symbol", svg)
	}

	if _, err := twofactor.QRCodeSVG(strings.Repeat("x", 3000), 192); !errors.Is(err, twofactor.ErrQRCodeTooLong) {
		t.Errorf("got %v, want ErrQRCodeTooLong", err)
	}
}
