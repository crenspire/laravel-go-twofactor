package twofactor_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"

	"github.com/crenspire/laravel-go-twofactor"
)

// start is the beginning of a 30-second time step, so tests can move
// through steps exactly.
var start = time.Unix(1_800_000_000, 0)

func TestEnableGivesTheUserASecretThatNeedsConfirming(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	ctx := client.Context()
	user := createUser(t, ctx, "taylor@example.com")
	dispatched := eventtest.New(client)

	setup, err := twofactor.Enable(ctx, &user)
	must(t, err)

	if len(setup.Secret) != 32 || len(setup.RecoveryCodes) != 8 {
		t.Fatalf("got the secret %q and %d recovery codes", setup.Secret, len(setup.RecoveryCodes))
	}
	if want := "otpauth://totp/Acme:taylor%40example.com?secret=" + setup.Secret + "&issuer=Acme"; !strings.HasPrefix(setup.URI, want) {
		t.Fatalf("got the URI %s, want it to start with %s", setup.URI, want)
	}
	svg, err := setup.QRCodeSVG()
	must(t, err)
	if !strings.HasPrefix(svg, "<svg") {
		t.Fatalf("got %.40s, want an SVG", svg)
	}

	// The row holds ciphertext, not the secret.
	client.AssertDatabaseHas("two_factor_authentications", db.Values{
		"authenticatable_type": "user",
		"authenticatable_id":   user.ID,
	})
	client.AssertDatabaseMissing("two_factor_authentications", db.Values{"secret": setup.Secret})
	dispatched.AssertDispatched[twofactor.Enabled[User]]()

	enabled, err := twofactor.IsEnabled(ctx, &user)
	check(t, enabled, err, false)
	ok, err := twofactor.Verify(ctx, &user, code(t, setup.Secret, start))
	check(t, ok, err, false)
}

func TestConfirmTurnsTwoFactorAuthenticationOnWithTheCurrentCode(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	ctx := client.Context()
	user := createUser(t, ctx, "taylor@example.com")
	setup, err := twofactor.Enable(ctx, &user)
	must(t, err)
	dispatched := eventtest.New(client)

	ok, err := twofactor.Confirm(ctx, &user, "000000")
	check(t, ok, err, code(t, setup.Secret, start) == "000000")
	ok, err = twofactor.Confirm(ctx, &user, code(t, setup.Secret, start))
	check(t, ok, err, true)

	enabled, err := twofactor.IsEnabled(ctx, &user)
	check(t, enabled, err, true)
	dispatched.AssertDispatchedTimes[twofactor.Confirmed[User]](1)

	if _, err := twofactor.Enable(ctx, &user); !errors.Is(err, twofactor.ErrAlreadyEnabled) {
		t.Fatalf("got %v, want ErrAlreadyEnabled", err)
	}
}

func TestEnablingAgainBeforeConfirmingStartsOver(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	ctx := client.Context()
	user := createUser(t, ctx, "taylor@example.com")

	first, err := twofactor.Enable(ctx, &user)
	must(t, err)
	second, err := twofactor.Enable(ctx, &user)
	must(t, err)

	if first.Secret == second.Secret {
		t.Fatal("enabling again kept the secret")
	}
	client.AssertDatabaseCount("two_factor_authentications", 1)
	again, err := twofactor.SetupOf(ctx, &user)
	must(t, err)
	if again.Secret != second.Secret || again.URI != second.URI {
		t.Fatal("SetupOf doesn't return the latest secret")
	}
}

func TestACodeWorksOnceWithinTheWindow(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	user, setup := enabledUser(t, client, "taylor@example.com")
	ctx := client.Context()

	// Confirming used the current code.
	ok, err := twofactor.Verify(ctx, &user, code(t, setup.Secret, start))
	check(t, ok, err, false)

	client.Travel(30 * time.Second)
	next := code(t, setup.Secret, client.Now())
	ok, err = twofactor.Verify(ctx, &user, next)
	check(t, ok, err, true)
	ok, err = twofactor.Verify(ctx, &user, next)
	check(t, ok, err, false)

	// The code of the step before the current one is still accepted, as
	// long as no later code was used.
	client.Travel(60 * time.Second)
	ok, err = twofactor.Verify(ctx, &user, code(t, setup.Secret, client.Now().Add(-30*time.Second)))
	check(t, ok, err, true)

	// A code from two steps ago is outside the window.
	client.Travel(30 * time.Second)
	ok, err = twofactor.Verify(ctx, &user, code(t, setup.Secret, client.Now().Add(-60*time.Second)))
	check(t, ok, err, false)
	ok, err = twofactor.Verify(ctx, &user, "12 34 56x")
	check(t, ok, err, false)
}

func TestAWindowOfZeroAcceptsOnlyTheCurrentCode(t *testing.T) {
	client := newApp(t, laraveltest.Env(map[string]string{"TWOFACTOR_WINDOW": "0"}))
	client.TravelTo(start)
	user, setup := enabledUser(t, client, "taylor@example.com")
	ctx := client.Context()

	client.Travel(60 * time.Second)
	ok, err := twofactor.Verify(ctx, &user, code(t, setup.Secret, client.Now().Add(-30*time.Second)))
	check(t, ok, err, false)
	ok, err = twofactor.Verify(ctx, &user, code(t, setup.Secret, client.Now()))
	check(t, ok, err, true)
}

func TestRecoveryCodesWorkOnce(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	user, setup := enabledUser(t, client, "taylor@example.com")
	ctx := client.Context()
	dispatched := eventtest.New(client)

	ok, err := twofactor.UseRecoveryCode(ctx, &user, "  "+strings.ToUpper(setup.RecoveryCodes[3])+" ")
	check(t, ok, err, true)
	ok, err = twofactor.UseRecoveryCode(ctx, &user, setup.RecoveryCodes[3])
	check(t, ok, err, false)
	ok, err = twofactor.UseRecoveryCode(ctx, &user, "not-a-code")
	check(t, ok, err, false)

	codes, err := twofactor.RecoveryCodes(ctx, &user)
	must(t, err)
	if len(codes) != 7 {
		t.Fatalf("got %d codes left, want 7", len(codes))
	}
	dispatched.AssertDispatched(func(e twofactor.RecoveryCodeUsed[User]) bool {
		return e.Model.ID == user.ID && e.Remaining == 7
	})
}

func TestRegeneratingRecoveryCodesReplacesThem(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	user, setup := enabledUser(t, client, "taylor@example.com")
	ctx := client.Context()
	dispatched := eventtest.New(client)

	codes, err := twofactor.RegenerateRecoveryCodes(ctx, &user)
	must(t, err)

	if len(codes) != 8 || codes[0] == setup.RecoveryCodes[0] {
		t.Fatalf("got %v", codes)
	}
	ok, err := twofactor.UseRecoveryCode(ctx, &user, setup.RecoveryCodes[0])
	check(t, ok, err, false)
	ok, err = twofactor.UseRecoveryCode(ctx, &user, codes[0])
	check(t, ok, err, true)
	dispatched.AssertDispatched[twofactor.RecoveryCodesRegenerated[User]]()
}

func TestDisableRemovesTheSecret(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	user, setup := enabledUser(t, client, "taylor@example.com")
	ctx := client.Context()
	dispatched := eventtest.New(client)

	must(t, twofactor.Disable(ctx, &user))

	client.AssertDatabaseCount("two_factor_authentications", 0)
	enabled, err := twofactor.IsEnabled(ctx, &user)
	check(t, enabled, err, false)
	client.Travel(30 * time.Second)
	ok, err := twofactor.Verify(ctx, &user, code(t, setup.Secret, client.Now()))
	check(t, ok, err, false)
	if _, err := twofactor.RecoveryCodes(ctx, &user); !errors.Is(err, twofactor.ErrNotEnabled) {
		t.Fatalf("got %v, want ErrNotEnabled", err)
	}
	dispatched.AssertDispatchedTimes[twofactor.Disabled[User]](1)

	// Disabling twice does nothing.
	must(t, twofactor.Disable(ctx, &user))
	dispatched.AssertDispatchedTimes[twofactor.Disabled[User]](1)
}

func TestEachUserHasTheirOwnSecret(t *testing.T) {
	client := newApp(t)
	client.TravelTo(start)
	taylor, setup := enabledUser(t, client, "taylor@example.com")
	abigail := createUser(t, client.Context(), "abigail@example.com")
	ctx := client.Context()

	enabled, err := twofactor.IsEnabled(ctx, &abigail)
	check(t, enabled, err, false)
	client.Travel(30 * time.Second)
	ok, err := twofactor.Verify(ctx, &abigail, code(t, setup.Secret, client.Now()))
	check(t, ok, err, false)
	ok, err = twofactor.Verify(ctx, &taylor, code(t, setup.Secret, client.Now()))
	check(t, ok, err, true)
}

func TestAnInvalidKeyTypeStopsTheApplication(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Config:   laraveltest.Config(),
		Env:      config.NewEnv(map[string]string{"TWOFACTOR_KEY_TYPE": "bigint"}),
		Packages: []laravel.Package{twofactor.New(twofactor.ForUser[User])},
	})

	if err == nil || !strings.Contains(err.Error(), "TWOFACTOR_KEY_TYPE") {
		t.Fatalf("got %v, want an error about TWOFACTOR_KEY_TYPE", err)
	}
}

func TestTheRoutesNeedAUserType(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Config:   laraveltest.Config(),
		Env:      config.NewEnv(nil),
		Packages: []laravel.Package{twofactor.New()},
	})
	if err == nil || !strings.Contains(err.Error(), "ForUser") {
		t.Fatalf("got %v, want an error about ForUser", err)
	}

	_, err = laravel.New(laravel.Options{
		Config:   laraveltest.Config(),
		Env:      config.NewEnv(map[string]string{"TWOFACTOR_ROUTES": "false"}),
		Packages: []laravel.Package{twofactor.New()},
	})
	if err != nil {
		t.Fatalf("got %v, want the application to start without routes", err)
	}
}
