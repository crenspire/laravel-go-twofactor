package twofactor

import (
	"cmp"
	"errors"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/rate"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
)

// Session keys of a login waiting for its code.
const (
	pendingIDKey       = "twofactor_login_id"
	pendingRememberKey = "twofactor_login_remember"
	pendingAtKey       = "twofactor_login_at"
)

// The messages the challenge shows.
const (
	invalidCodeMessage     = "The provided two factor authentication code was invalid."
	invalidRecoveryMessage = "The provided two factor recovery code was invalid."
	missingCodeMessage     = "Please enter your authentication code or a recovery code."
	throttledMessage       = "Too many attempts. Please try again in :seconds seconds."
)

// Page renders one of the package's pages. See [Views].
type Page func(r *web.Request) *web.Response

// ForUser installs the package for your user type U, which the login
// challenge logs in and the management routes act for. Pass it to [New]
// as it is:
//
//	twofactor.New(twofactor.ForUser[models.User])
//
// The challenge finds the pending user with auth.ModelUsers. If your
// application registers its own auth.Users in laravel.Options.Users, pass the
// same value to [ForUsers] instead, so the challenge finds users as logins
// do.
func ForUser[U auth.Authenticatable](cfg *Config) {
	cfg.users = users[U]{provider: auth.ModelUsers[U]{}}
}

// ForUsers installs the package for your user type U, finding the pending
// user of the login challenge with provider:
//
//	twofactor.New(twofactor.ForUsers[models.User](models.Users{}))
func ForUsers[U auth.Authenticatable](provider auth.Users[U]) func(cfg *Config) {
	return func(cfg *Config) {
		cfg.users = users[U]{provider: provider}
	}
}

// userType holds the handlers that need the application's user type.
type userType interface {
	storeChallenge(p *TwoFactor, r *web.Request) *web.Response
	enable(r *web.Request) *web.Response
	confirm(r *web.Request) *web.Response
	disable(r *web.Request) *web.Response
	qrCode(r *web.Request) *web.Response
	secretKey(r *web.Request) *web.Response
	recoveryCodes(r *web.Request) *web.Response
	regenerateRecoveryCodes(r *web.Request) *web.Response
}

type users[U auth.Authenticatable] struct {
	provider auth.Users[U]
}

// Challenge starts the login challenge for user, who entered the right
// password, when they have two-factor authentication, and reports whether it
// did. Instead of logging them in, it remembers them in the session until
// they enter a code at the route named twofactor.challenge, which then logs
// them in with remember. Call it between auth.Validate and auth.Login:
//
//	user, err := auth.Validate[models.User](r, form.Email, form.Password)
//	if err != nil {
//		return web.Fail(err)
//	}
//	if user == nil {
//		return web.Invalid("email", "These credentials do not match our records.")
//	}
//
//	challenged, err := twofactor.Challenge(r, user, form.Remember)
//	if err != nil {
//		return web.Fail(err)
//	}
//	if challenged {
//		return twofactor.ChallengeResponse(r)
//	}
//
//	if err := auth.Login(r, user, form.Remember); err != nil {
//		return web.Fail(err)
//	}
func Challenge[U auth.Authenticatable](r *web.Request, user *U, remember bool) (bool, error) {
	enabled, err := IsEnabled(r, user)
	if err != nil || !enabled {
		return false, err
	}

	s := r.Session()
	s.Put(pendingIDKey, (*user).AuthIdentifier())
	s.Put(pendingRememberKey, remember)
	s.Put(pendingAtKey, date.Now(r).Unix())

	return true, nil
}

// ChallengeResponse sends a browser to the challenge page, and tells a JSON
// client {"two_factor": true}, as Fortify does, so it shows its own form.
func ChallengeResponse(r *web.Request) *web.Response {
	if r.ExpectsJSON() {
		return web.JSON(map[string]bool{"two_factor": true})
	}

	return web.RedirectRoute("twofactor.challenge")
}

// HasPendingChallenge reports whether the session holds a login waiting for
// its code that hasn't timed out.
func HasPendingChallenge(r *web.Request) bool {
	_, ok := pendingID(r)

	return ok
}

func pendingID(r *web.Request) (string, bool) {
	if !r.HasSession() {
		return "", false
	}
	s := r.Session()
	id, ok := s.Value[string](pendingIDKey)
	at, hasAt := s.Value[int64](pendingAtKey)
	if !ok || id == "" || !hasAt {
		return "", false
	}
	if date.Now(r).Sub(time.Unix(at, 0)) > From(r).cfg.ChallengeTimeout {
		forgetPending(r)
		return "", false
	}

	return id, true
}

func forgetPending(r *web.Request) {
	r.Session().Forget(pendingIDKey, pendingRememberKey, pendingAtKey)
}

// ChallengeForm is the input of the challenge: a code from the
// authenticator app, or else a recovery code.
type ChallengeForm struct {
	Code         string `json:"code"`
	RecoveryCode string `json:"recovery_code"`
}

// Rules validates the form.
func (f *ChallengeForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Code, rule.Max(64)),
		rule.Field(&f.RecoveryCode, rule.Max(64)),
	)
}

// showChallenge answers GET /two-factor-challenge.
func (p *TwoFactor) showChallenge(r *web.Request) *web.Response {
	if !HasPendingChallenge(r) {
		return toLogin(r)
	}
	if p.cfg.Views.Challenge != nil {
		return p.cfg.Views.Challenge(r)
	}

	return web.View("twofactor::challenge", nil)
}

// storeChallenge answers POST /two-factor-challenge.
func (p *TwoFactor) storeChallenge(r *web.Request) *web.Response {
	return p.cfg.users.storeChallenge(p, r)
}

func (u users[U]) storeChallenge(p *TwoFactor, r *web.Request) *web.Response {
	id, ok := pendingID(r)
	if !ok {
		return toLogin(r)
	}

	form, err := r.Validate[ChallengeForm]()
	if err != nil {
		return web.Fail(err)
	}
	recovery := normalizeCode(form.Code) == "" && form.RecoveryCode != ""
	field := "code"
	if recovery {
		field = "recovery_code"
	}

	key := "twofactor:" + id + "|" + r.IP()
	if _, err := rate.Attempt(r, key, rate.PerMinute(p.cfg.ChallengeLimit)); err != nil {
		if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
			return web.Fail(tooMany.On(field, throttledMessage))
		}

		return web.Fail(err)
	}
	if !recovery && normalizeCode(form.Code) == "" {
		return web.Invalid("code", missingCodeMessage)
	}

	user, err := u.provider.Find(r, id)
	if err != nil {
		return web.Fail(err)
	}
	if user == nil {
		forgetPending(r)
		return toLogin(r)
	}

	var passed bool
	if recovery {
		passed, err = UseRecoveryCode(r, user, form.RecoveryCode)
	} else {
		passed, err = Verify(r, user, form.Code)
	}
	if err != nil {
		return web.Fail(err)
	}
	if !passed {
		if err := event.Dispatch(r, ChallengeFailed[U]{User: *user, RecoveryCode: recovery}); err != nil {
			return web.Fail(err)
		}
		if recovery {
			return web.Invalid(field, invalidRecoveryMessage)
		}

		return web.Invalid(field, invalidCodeMessage)
	}

	if err := rate.Clear(r, key); err != nil {
		return web.Fail(err)
	}
	remember, _ := r.Session().Value[bool](pendingRememberKey)
	forgetPending(r)
	if err := event.Dispatch(r, ChallengePassed[U]{User: *user, RecoveryCode: recovery}); err != nil {
		return web.Fail(err)
	}
	if err := auth.Login(r, user, remember); err != nil {
		return web.Fail(err)
	}

	if r.ExpectsJSON() {
		return web.NoContent()
	}

	return p.redirectHome(r)
}

// toLogin answers a challenge request without a pending login the way a
// guest is answered: a redirect to the login route, or a 401.
func toLogin(r *web.Request) *web.Response {
	if !r.ExpectsJSON() && urls.Has(r, "login") {
		return web.RedirectRoute("login")
	}

	return web.Fail(auth.ErrUnauthenticated)
}

// redirectHome sends the user to the page they intended to visit, or else to
// Config.Home, the route named dashboard, the route named home, or /.
func (p *TwoFactor) redirectHome(r *web.Request) *web.Response {
	home := p.cfg.Home
	switch {
	case home != "":
	case urls.Has(r, "dashboard"):
		home, _ = urls.Route(r, "dashboard")
	case urls.Has(r, "home"):
		home, _ = urls.Route(r, "home")
	}

	return auth.RedirectIntended(cmp.Or(home, urls.To(r, "/")))
}
