// Package twofactor adds two-factor authentication to a Laravel Go
// application, like Laravel Fortify's: time-based one-time passwords (RFC
// 6238) from an authenticator app, single-use recovery codes, a login
// challenge after the password, and a password confirmation middleware.
//
// Secrets and recovery codes are stored encrypted with the application's key
// in the two_factor_authentications table, keyed polymorphically by the user,
// so the users table needs no new columns:
//
//	setup, err := twofactor.Enable(r, user)           // show setup.QRCodeSVG()
//	ok, err := twofactor.Confirm(r, user, form.Code)  // the first code turns it on
//	ok, err = twofactor.Verify(r, user, form.Code)    // later codes
//
// Install it by listing it in laravel.Options.Packages with your user type:
//
//	Packages: []laravel.Package{twofactor.New(twofactor.ForUser[models.User])},
package twofactor

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	laravel "go.laravel.com"

	"github.com/crenspire/laravel-go-twofactor/migrations"
)

// Key types for the authenticatable_id column of the
// two_factor_authentications table. Pick the one that matches the primary key
// of your users.
const (
	// KeyInt stores user keys in a big integer column, for int64 IDs.
	KeyInt = "int"
	// KeyUUID stores user keys in a UUID column, for uuid.UUID IDs.
	KeyUUID = "uuid"
	// KeyString stores user keys in a string column, for ULIDs and other
	// string IDs.
	KeyString = "string"
)

// Config is the package's settings.
type Config struct {
	// Issuer names your application in authenticator apps.
	// TWOFACTOR_ISSUER sets it, and it is APP_NAME unless set.
	Issuer string
	// Window is how many 30-second steps before and after the current one a
	// code is still accepted, to allow for clock drift. TWOFACTOR_WINDOW sets
	// it, and it is 1 unless set. It must be between 0 and 10.
	Window int
	// KeyType is the column type of authenticatable_id: KeyInt, KeyUUID, or
	// KeyString. TWOFACTOR_KEY_TYPE sets it, and it is KeyInt unless set.
	// Changing it after the migrations have run needs a migration of your
	// own.
	KeyType string
	// Routes registers the challenge, password confirmation, and management
	// routes. TWOFACTOR_ROUTES sets it, and it is on unless set. The routes
	// need a user type: install the package with [ForUser] or [ForUsers].
	Routes bool
	// ChallengeLimit is how many challenge attempts a pending login may make
	// per minute. TWOFACTOR_CHALLENGE_LIMIT sets it, and it is 5 unless set.
	ChallengeLimit int
	// ChallengeTimeout is how long a pending login waits for its code before
	// the user must enter their password again. TWOFACTOR_CHALLENGE_TIMEOUT
	// sets it in seconds, and it is 600 (10 minutes) unless set.
	ChallengeTimeout time.Duration
	// PasswordTimeout is how long a password confirmation lasts before
	// [RequirePassword] asks for the password again.
	// TWOFACTOR_PASSWORD_TIMEOUT sets it in seconds, and it is 10800 (3
	// hours) unless set.
	PasswordTimeout time.Duration
	// QRCodeSize is the width and height of [Setup.QRCodeSVG] in pixels. It
	// is 192 unless set.
	QRCodeSize int
	// Home is the path the challenge and password confirmation send users to
	// when no page was intended. Empty sends them to the route named
	// dashboard, else home, else /.
	Home string
	// Views render the package's pages. Leave them nil to render the
	// package's views, which an application may override in
	// resources/views/vendor/twofactor, or set them to render Inertia pages.
	Views Views

	users userType
}

// Views render the pages of the package's routes. Each nil view renders the
// package's own HTML view. For an Inertia application:
//
//	cfg.Views.Challenge = func(r *web.Request) *web.Response {
//		return inertia.Render("Auth/TwoFactorChallenge")
//	}
type Views struct {
	// Challenge renders the form that asks for a code or a recovery code
	// during login. It posts code or recovery_code to the route named
	// twofactor.challenge.store.
	Challenge Page
	// ConfirmPassword renders the form that asks for the user's password
	// before a sensitive page. It posts password to the route named
	// twofactor.password.confirm.store.
	ConfirmPassword Page
}

// TwoFactor is the package. Install it with laravel.Options.Packages.
type TwoFactor struct {
	configure []func(cfg *Config)
	cfg       Config
}

// New returns the package. Each configure function changes the settings that
// the package read from the environment:
//
//	twofactor.New(twofactor.ForUser[models.User], func(cfg *twofactor.Config) {
//		cfg.Window = 0
//	})
func New(configure ...func(cfg *Config)) *TwoFactor {
	return &TwoFactor{configure: configure}
}

// Register installs the package in an application.
func (p *TwoFactor) Register(app *laravel.Registrar) error {
	env := app.Env()
	appName := "Laravel"
	if cfg := app.Config(); cfg != nil && cfg.App.Name != "" {
		appName = cfg.App.Name
	}
	cfg := Config{
		Issuer:           env.String("TWOFACTOR_ISSUER", appName),
		Window:           env.Int("TWOFACTOR_WINDOW", 1),
		KeyType:          env.String("TWOFACTOR_KEY_TYPE", KeyInt),
		Routes:           env.Bool("TWOFACTOR_ROUTES", true),
		ChallengeLimit:   env.Int("TWOFACTOR_CHALLENGE_LIMIT", 5),
		ChallengeTimeout: time.Duration(env.Int("TWOFACTOR_CHALLENGE_TIMEOUT", 600)) * time.Second,
		PasswordTimeout:  time.Duration(env.Int("TWOFACTOR_PASSWORD_TIMEOUT", 10800)) * time.Second,
		QRCodeSize:       192,
	}
	for _, change := range p.configure {
		change(&cfg)
	}
	if err := cfg.check(); err != nil {
		return err
	}
	p.cfg = cfg

	app.Services(p)
	app.Migrations(migrations.For(cfg.KeyType)...)
	views, err := viewFiles()
	if err != nil {
		return err
	}
	app.Views("twofactor", views)
	if cfg.Routes {
		app.Web(p.routes)
	}

	return nil
}

func (cfg Config) check() error {
	switch {
	case !slices.Contains([]string{KeyInt, KeyUUID, KeyString}, cfg.KeyType):
		return fmt.Errorf("twofactor: the key type %q isn't one of int, uuid, or string: set TWOFACTOR_KEY_TYPE to the type of your users' IDs", cfg.KeyType)
	case cfg.Window < 0 || cfg.Window > 10:
		return fmt.Errorf("twofactor: the window %d isn't between 0 and 10: set TWOFACTOR_WINDOW to the number of 30-second steps to accept on either side, usually 1", cfg.Window)
	case strings.TrimSpace(cfg.Issuer) == "":
		return fmt.Errorf("twofactor: the issuer is empty: set TWOFACTOR_ISSUER or APP_NAME to your application's name")
	case cfg.ChallengeLimit < 1:
		return fmt.Errorf("twofactor: the challenge limit %d isn't positive: set TWOFACTOR_CHALLENGE_LIMIT to the attempts allowed per minute, usually 5", cfg.ChallengeLimit)
	case cfg.ChallengeTimeout <= 0 || cfg.PasswordTimeout <= 0:
		return fmt.Errorf("twofactor: TWOFACTOR_CHALLENGE_TIMEOUT and TWOFACTOR_PASSWORD_TIMEOUT must be positive numbers of seconds")
	case cfg.QRCodeSize <= 0:
		return fmt.Errorf("twofactor: the QR code size %d isn't positive", cfg.QRCodeSize)
	case cfg.Routes && cfg.users == nil:
		return fmt.Errorf("twofactor: the routes need your user type: install the package with twofactor.New(twofactor.ForUser[models.User]), or set TWOFACTOR_ROUTES=false")
	}

	return nil
}

// Config returns the settings the package registered with.
func (p *TwoFactor) Config() Config {
	return p.cfg
}

// From returns the TwoFactor that ctx's application installed. It panics if
// the application didn't list the package in laravel.Options.Packages.
func From(ctx context.Context) *TwoFactor {
	return laravel.ServicesOf[*TwoFactor](ctx)
}
