package twofactor

import (
	"net/http"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
)

// passwordConfirmedKey is the session key of when the user last confirmed
// their password, in Unix seconds. It is the key Laravel uses in PHP.
const passwordConfirmedKey = "auth.password_confirmed_at"

// intendedKey is the session key auth.Authenticate stores the intended URL
// under, which auth.RedirectIntended reads.
const intendedKey = "url.intended"

// RequirePassword is a middleware that asks the logged-in user for their
// password again before a sensitive page, such as the two-factor settings,
// like Laravel's password.confirm middleware. It lets the request through
// when the user confirmed their password within Timeout. Otherwise it sends a
// browser to the route named password.confirm, or else to the package's
// twofactor.password.confirm, which brings them back afterwards, and answers
// a JSON request with 423 Locked:
//
//	route.Middleware(auth.Authenticate{}, twofactor.RequirePassword{}).
//		Get("/settings/security", security.Show)
//
// List it after auth.Authenticate.
type RequirePassword struct {
	// Timeout is how long a confirmation lasts. Zero uses
	// TWOFACTOR_PASSWORD_TIMEOUT.
	Timeout time.Duration
}

// Handle lets the request through or asks for the password.
func (m RequirePassword) Handle(r *web.Request, next web.Next) *web.Response {
	if err := auth.Authenticated(r); err != nil {
		return web.Fail(err)
	}
	timeout := m.Timeout
	if timeout <= 0 {
		timeout = From(r).cfg.PasswordTimeout
	}
	if PasswordConfirmedWithin(r, timeout) {
		return next(r)
	}

	if r.ExpectsJSON() {
		return web.JSON(map[string]string{"message": "Password confirmation required."}).
			WithStatus(http.StatusLocked)
	}
	for _, name := range []string{"password.confirm", "twofactor.password.confirm"} {
		if urls.Has(r, name) {
			if r.Method == http.MethodGet {
				r.Session().Put(intendedKey, r.FullURL())
			}

			return web.RedirectRoute(name)
		}
	}

	return web.Abort(http.StatusLocked)
}

// ConfirmPassword records in the session that the user confirmed their
// password now, so [RequirePassword] lets them through until it times out.
// Call it after checking the password yourself, such as with
// auth.CheckPassword.
func ConfirmPassword(r *web.Request) {
	r.Session().Put(passwordConfirmedKey, date.Now(r).Unix())
}

// PasswordConfirmedWithin reports whether the user confirmed their password
// within timeout.
func PasswordConfirmedWithin(r *web.Request, timeout time.Duration) bool {
	if !r.HasSession() {
		return false
	}
	at, ok := r.Session().Value[int64](passwordConfirmedKey)

	return ok && date.Now(r).Sub(time.Unix(at, 0)) < timeout
}

// ConfirmPasswordForm is the input of the password confirmation.
type ConfirmPasswordForm struct {
	Password string `json:"password"`
}

// Rules validates the form: the password must be the logged-in user's.
func (f *ConfirmPasswordForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Password, rule.Required, auth.CurrentPassword),
	)
}

// showConfirmPassword answers GET /user/confirm-password.
func (p *TwoFactor) showConfirmPassword(r *web.Request) *web.Response {
	if p.cfg.Views.ConfirmPassword != nil {
		return p.cfg.Views.ConfirmPassword(r)
	}

	return web.View("twofactor::confirm-password", nil)
}

// storeConfirmPassword answers POST /user/confirm-password.
func (p *TwoFactor) storeConfirmPassword(r *web.Request) *web.Response {
	if _, err := r.Validate[ConfirmPasswordForm](); err != nil {
		return web.Fail(err)
	}
	ConfirmPassword(r)

	if r.ExpectsJSON() {
		return web.Created(map[string]bool{"confirmed": true})
	}

	return p.redirectHome(r)
}
