package twofactor_test

import (
	"net/url"
	"testing"
	"time"

	"go.laravel.com/laraveltest"

	"github.com/crenspire/laravel-go-twofactor"
)

func TestRequirePasswordAsksForThePasswordAndReturns(t *testing.T) {
	// A short timeout, so travelling past it doesn't also outlive the session.
	client := newApp(t, laraveltest.Env(map[string]string{"TWOFACTOR_PASSWORD_TIMEOUT": "600"}))
	user := createUser(t, client.Context(), "taylor@example.com")
	client.Post("/login", credentials(user.Email)).AssertAuthenticatedAs(&user)

	client.Get("/secret").AssertRedirect("/user/confirm-password").
		AssertOK().
		AssertViewIs("twofactor::confirm-password")
	client.GetJSON("/secret").AssertStatus(423)

	client.Post("/user/confirm-password", url.Values{"password": {"wrong"}}).AssertInvalid("password")
	client.Post("/user/confirm-password", url.Values{"password": {"password"}}).
		AssertRedirectContains("/secret")
	client.Get("/secret").AssertOK().AssertSee("ok")

	client.Travel(10*time.Minute + time.Second)
	client.Get("/secret").AssertRedirect("/user/confirm-password")
}

func TestGuestsCantConfirmAPassword(t *testing.T) {
	client := newApp(t)

	client.Get("/secret").AssertRedirect("/login")
	client.Get("/user/confirm-password").AssertRedirect("/login")
}

func TestTheManagementRoutesEnableAndConfirm(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	user := createUser(t, client.Context(), "taylor@example.com")
	client.Post("/login", credentials(user.Email)).AssertAuthenticatedAs(&user)

	// The routes need a confirmed password.
	client.PostJSON("/user/two-factor-authentication", nil).AssertStatus(423)
	client.PostJSON("/user/confirm-password", map[string]any{"password": "password"}).AssertCreated()

	client.PostJSON("/user/two-factor-authentication", nil).AssertNoContent()
	client.GetJSON("/user/two-factor-qr-code").AssertOK().AssertJSONPathWhere("svg", func(svg string) bool {
		return len(svg) > 100
	})
	secret := client.GetJSON("/user/two-factor-secret-key").AssertOK().JSON[map[string]string]()["secretKey"]
	codes := client.GetJSON("/user/two-factor-recovery-codes").AssertOK().JSON[[]string]()
	if len(codes) != 8 {
		t.Fatalf("got %d recovery codes, want 8", len(codes))
	}

	client.PostJSON("/user/confirmed-two-factor-authentication", map[string]any{"code": wrongCode(code(t, secret, start))}).
		AssertUnprocessable()
	client.PostJSON("/user/confirmed-two-factor-authentication", map[string]any{"code": code(t, secret, start)}).
		AssertNoContent()

	enabled, err := twofactor.IsEnabled(client.Context(), &user)
	check(t, enabled, err, true)
	client.PostJSON("/user/two-factor-authentication", nil).AssertStatus(409)

	regenerated := client.PostJSON("/user/two-factor-recovery-codes", nil).AssertOK().JSON[[]string]()
	if len(regenerated) != 8 || regenerated[0] == codes[0] {
		t.Fatalf("got %v", regenerated)
	}

	client.DeleteJSON("/user/two-factor-authentication").AssertNoContent()
	enabled, err = twofactor.IsEnabled(client.Context(), &user)
	check(t, enabled, err, false)
}
