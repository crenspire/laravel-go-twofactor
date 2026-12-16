package twofactor

import (
	"embed"
	"io/fs"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
)

//go:embed views
var views embed.FS

func viewFiles() (fs.FS, error) {
	return fs.Sub(views, "views")
}

// routes adds the package's routes to the web group:
//
//	GET    /two-factor-challenge                twofactor.challenge
//	POST   /two-factor-challenge                twofactor.challenge.store
//	GET    /user/confirm-password               twofactor.password.confirm
//	POST   /user/confirm-password               twofactor.password.confirm.store
//	POST   /user/two-factor-authentication      twofactor.enable
//	DELETE /user/two-factor-authentication      twofactor.disable
//	POST   /user/confirmed-two-factor-authentication  twofactor.confirm
//	GET    /user/two-factor-qr-code             twofactor.qr-code
//	GET    /user/two-factor-secret-key          twofactor.secret-key
//	GET    /user/two-factor-recovery-codes      twofactor.recovery-codes
//	POST   /user/two-factor-recovery-codes      twofactor.recovery-codes.store
//
// The paths are Fortify's, so a frontend written for Fortify works.
func (p *TwoFactor) routes(route *routing.Router, _ *config.Config) {
	u := p.cfg.users

	route.Middleware(auth.RedirectIfAuthenticated{}).Group(func(route *routing.Router) {
		route.Get("/two-factor-challenge", p.showChallenge).Name("twofactor.challenge")
		route.Post("/two-factor-challenge", p.storeChallenge).Name("twofactor.challenge.store")
	})

	route.Middleware(auth.Authenticate{}).Group(func(route *routing.Router) {
		route.Get("/user/confirm-password", p.showConfirmPassword).Name("twofactor.password.confirm")
		route.Post("/user/confirm-password", p.storeConfirmPassword).Name("twofactor.password.confirm.store")

		route.Middleware(RequirePassword{}).Group(func(route *routing.Router) {
			route.Post("/user/two-factor-authentication", u.enable).Name("twofactor.enable")
			route.Delete("/user/two-factor-authentication", u.disable).Name("twofactor.disable")
			route.Post("/user/confirmed-two-factor-authentication", u.confirm).Name("twofactor.confirm")
			route.Get("/user/two-factor-qr-code", u.qrCode).Name("twofactor.qr-code")
			route.Get("/user/two-factor-secret-key", u.secretKey).Name("twofactor.secret-key")
			route.Get("/user/two-factor-recovery-codes", u.recoveryCodes).Name("twofactor.recovery-codes")
			route.Post("/user/two-factor-recovery-codes", u.regenerateRecoveryCodes).Name("twofactor.recovery-codes.store")
		})
	})
}

// ConfirmForm is the input that confirms two-factor authentication: the
// first code from the authenticator app.
type ConfirmForm struct {
	Code string `json:"code"`
}

// Rules validates the form.
func (f *ConfirmForm) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Code, rule.Required, rule.Max(64)))
}

// done answers a management request: 200 with body for a JSON client, or a
// redirect back with status flashed, as Fortify does.
func done(r *web.Request, status string, body any) *web.Response {
	if r.ExpectsJSON() {
		if body == nil {
			return web.NoContent()
		}

		return web.JSON(body)
	}

	return web.Back().With("status", status)
}

func (u users[U]) enable(r *web.Request) *web.Response {
	user := r.User[U]()
	if _, err := Enable(r, user); err != nil {
		return web.Fail(err)
	}

	return done(r, "two-factor-authentication-enabled", nil)
}

func (u users[U]) confirm(r *web.Request) *web.Response {
	form, err := r.Validate[ConfirmForm]()
	if err != nil {
		return web.Fail(err)
	}
	ok, err := Confirm(r, r.User[U](), form.Code)
	if err != nil {
		return web.Fail(err)
	}
	if !ok {
		return web.Invalid("code", invalidCodeMessage)
	}

	return done(r, "two-factor-authentication-confirmed", nil)
}

func (u users[U]) disable(r *web.Request) *web.Response {
	if err := Disable(r, r.User[U]()); err != nil {
		return web.Fail(err)
	}

	return done(r, "two-factor-authentication-disabled", nil)
}

func (u users[U]) qrCode(r *web.Request) *web.Response {
	setup, err := SetupOf(r, r.User[U]())
	if err != nil {
		return web.Fail(err)
	}
	svg, err := setup.QRCodeSVG()
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]string{"svg": svg, "url": setup.URI})
}

func (u users[U]) secretKey(r *web.Request) *web.Response {
	setup, err := SetupOf(r, r.User[U]())
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]string{"secretKey": setup.Secret})
}

func (u users[U]) recoveryCodes(r *web.Request) *web.Response {
	codes, err := RecoveryCodes(r, r.User[U]())
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(codes)
}

func (u users[U]) regenerateRecoveryCodes(r *web.Request) *web.Response {
	codes, err := RegenerateRecoveryCodes(r, r.User[U]())
	if err != nil {
		return web.Fail(err)
	}

	return done(r, "recovery-codes-generated", codes)
}
