package twofactor_test

import (
	"net/url"
	"testing"
	"time"

	"go.laravel.com/eventtest"

	"github.com/crenspire/laravel-go-twofactor"
)

func credentials(email string) url.Values {
	return url.Values{"email": {email}, "password": {"password"}}
}

// wrongCode returns a code that isn't valid.
func wrongCode(valid string) string {
	if valid == "000000" {
		return "111111"
	}

	return "000000"
}

func TestUsersWithoutTwoFactorAuthenticationLogInWithTheirPassword(t *testing.T) {
	client := newApp(t)
	user := createUser(t, client.Context(), "taylor@example.com")

	client.Post("/login", credentials(user.Email)).
		AssertRedirect("/dashboard").
		AssertAuthenticatedAs(&user)
}

func TestTheChallengeLogsTheUserInWithACode(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	user, setup := enabledUser(t, client, "taylor@example.com")

	client.Post("/login", credentials(user.Email)).
		AssertRedirect("/two-factor-challenge").
		AssertGuest()
	client.Get("/two-factor-challenge").AssertOK().AssertViewIs("twofactor::challenge")

	client.Travel(30 * time.Second)
	valid := code(t, setup.Secret, client.Now())
	dispatched := eventtest.New(client)

	client.Post("/two-factor-challenge", url.Values{"code": {wrongCode(valid)}}).
		AssertInvalid("code").
		AssertGuest()
	dispatched.AssertDispatched[twofactor.ChallengeFailed[User]]()

	client.Post("/two-factor-challenge", url.Values{"code": {valid}}).
		AssertRedirect("/dashboard").
		AssertAuthenticatedAs(&user)
	dispatched.AssertDispatched(func(e twofactor.ChallengePassed[User]) bool {
		return e.User.ID == user.ID && !e.RecoveryCode
	})

	client.Get("/dashboard").AssertOK()
}

func TestTheChallengeAcceptsARecoveryCodeOnce(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	user, setup := enabledUser(t, client, "taylor@example.com")

	client.Post("/login", credentials(user.Email)).AssertRedirect("/two-factor-challenge")
	client.Post("/two-factor-challenge", url.Values{"recovery_code": {setup.RecoveryCodes[0]}}).
		AssertRedirect("/dashboard").
		AssertAuthenticatedAs(&user)

	other := client.NewBrowser()
	other.Post("/login", credentials(user.Email)).AssertRedirect("/two-factor-challenge")
	other.Post("/two-factor-challenge", url.Values{"recovery_code": {setup.RecoveryCodes[0]}}).
		AssertInvalid("recovery_code").
		AssertGuest()
}

func TestTheChallengeNeedsAPendingLogin(t *testing.T) {
	client := newApp(t)

	client.Get("/two-factor-challenge").AssertRedirect("/login")
	client.Post("/two-factor-challenge", url.Values{"code": {"123456"}}).AssertRedirect("/login")
	client.PostJSON("/two-factor-challenge", map[string]any{"code": "123456"}).AssertUnauthorized()
}

func TestAPendingLoginTimesOut(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	user, setup := enabledUser(t, client, "taylor@example.com")

	client.Post("/login", credentials(user.Email)).AssertRedirect("/two-factor-challenge")
	client.Travel(11 * time.Minute)

	client.Post("/two-factor-challenge", url.Values{"code": {code(t, setup.Secret, client.Now())}}).
		AssertRedirect("/login").
		AssertGuest()
}

func TestTheChallengeIsRateLimited(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	user, setup := enabledUser(t, client, "taylor@example.com")

	client.Post("/login", credentials(user.Email)).AssertRedirect("/two-factor-challenge")
	client.Travel(30 * time.Second)
	valid := code(t, setup.Secret, client.Now())

	for range 5 {
		client.Post("/two-factor-challenge", url.Values{"code": {wrongCode(valid)}}).AssertInvalid("code")
	}

	// The limit blocks even the right code.
	client.Post("/two-factor-challenge", url.Values{"code": {valid}}).
		AssertInvalid("code").
		AssertGuest()
}

func TestJSONClientsAreToldToSendACode(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	user, setup := enabledUser(t, client, "taylor@example.com")

	client.PostJSON("/login", map[string]any{"email": user.Email, "password": "password"}).
		AssertOK().
		AssertJSON(map[string]any{"two_factor": true})

	client.Travel(30 * time.Second)
	client.PostJSON("/two-factor-challenge", map[string]any{"code": "abc"}).AssertUnprocessable()
	client.PostJSON("/two-factor-challenge", map[string]any{"code": code(t, setup.Secret, client.Now())}).
		AssertNoContent().
		AssertAuthenticatedAs(&user)
}
