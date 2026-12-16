# Two-Factor Authentication

<!-- crenspire:header -->
[![Go Reference](https://pkg.go.dev/badge/github.com/crenspire/laravel-go-twofactor.svg)](https://pkg.go.dev/github.com/crenspire/laravel-go-twofactor) ![Laravel Go 0.3](https://img.shields.io/badge/Laravel%20Go-0.3-ff2d20) ![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00add8) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Also available for Laravel Rust: [crenspire/laravel-rust-twofactor](https://github.com/crenspire/laravel-rust-twofactor).

<!-- crenspire:docs -->
**Documentation:** [crenspire.github.io/laravel-go-twofactor](https://crenspire.github.io/laravel-go-twofactor/)

Two-factor authentication for [Laravel Go](https://laravel.com/go), in the spirit of Laravel Fortify's: codes from an authenticator app (TOTP, RFC 6238), single-use recovery codes, a login challenge after the password, and a password confirmation middleware.

> [!NOTE]
> Laravel Go is in beta (0.x). This package targets `go.laravel.com` v0.3 and may need changes when the framework releases breaking changes.

- [Installation](#installation)
- [Configuration](#configuration)
- [Turning it on](#turning-it-on)
- [Logging in](#logging-in)
- [Recovery codes](#recovery-codes)
- [Confirming passwords](#confirming-passwords)
- [Routes](#routes)
- [Views and Inertia](#views-and-inertia)
- [Events](#events)
- [Testing](#testing)
- [Roadmap](#roadmap)

## Installation

```shell
go get github.com/crenspire/laravel-go-twofactor
```

List the package in `bootstrap/app.go` with your user type:

```go
import "github.com/crenspire/laravel-go-twofactor"

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{twofactor.New(twofactor.ForUser[models.User])},
		// ...
	}
}
```

If your application registers its own `auth.Users` in `Options.Users` (for example to exclude suspended users), pass it to `ForUsers` instead, so the login challenge finds users as your logins do:

```go
twofactor.New(twofactor.ForUsers[models.User](models.Users{}))
```

Then run your migrations. The package adds one table, `two_factor_authentications`, keyed by `authenticatable_type` and `authenticatable_id`, so your `users` table needs no new columns:

```shell
laravel migrate
```

The secret and the recovery codes are encrypted with `APP_KEY`, like any `crypt.Encrypted` column. Keep old keys in `APP_PREVIOUS_KEYS` when you rotate it, as the [encryption guide](https://laravel.com/go/docs/encryption#rotating-your-encryption-key) describes.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `TWOFACTOR_ISSUER` | `APP_NAME` | Your application's name in authenticator apps. |
| `TWOFACTOR_WINDOW` | `1` | How many 30-second steps before and after the current one a code is still accepted (0 to 10). |
| `TWOFACTOR_KEY_TYPE` | `int` | Column type of `authenticatable_id`: `int`, `uuid`, or `string`. Set it before the first `migrate`. |
| `TWOFACTOR_ROUTES` | `true` | Register the challenge, password confirmation, and management [routes](#routes). |
| `TWOFACTOR_CHALLENGE_LIMIT` | `5` | Challenge attempts per minute for each pending login and IP address. |
| `TWOFACTOR_CHALLENGE_TIMEOUT` | `600` | Seconds a pending login waits for its code. |
| `TWOFACTOR_PASSWORD_TIMEOUT` | `10800` | Seconds a password confirmation lasts. |

You may also change settings in code:

```go
twofactor.New(twofactor.ForUser[models.User], func(cfg *twofactor.Config) {
	cfg.Home = "/projects"
	cfg.QRCodeSize = 256
})
```

Codes have 6 digits, last 30 seconds, and use HMAC-SHA1, the only parameters every authenticator app supports.

## Turning it on

Turning on two-factor authentication takes two steps. `Enable` gives the user a new secret and eight recovery codes, and returns what they need to add the account to their authenticator app:

```go
func Enable(r *web.Request) *web.Response {
	user := r.User[models.User]()

	setup, err := twofactor.Enable(r, user)
	if err != nil {
		return web.Fail(err)
	}
	svg, err := setup.QRCodeSVG()
	if err != nil {
		return web.Fail(err)
	}

	return inertia.Render("Settings/TwoFactor", inertia.Props{
		"qrCode":        svg,          // an <svg> element: render it as HTML
		"secret":        setup.Secret, // for typing in by hand
		"recoveryCodes": setup.RecoveryCodes,
	})
}
```

The package draws the QR code itself, as an SVG of the `otpauth://` URI in `setup.URI`, so it needs no image library. If you'd rather draw it in the browser, pass `setup.URI` to a JavaScript QR code library.

Two-factor authentication stays off until the user proves their app works by entering its current code. `Confirm` turns it on:

```go
confirmed, err := twofactor.Confirm(r, user, form.Code)
if err != nil {
	return web.Fail(err)
}
if !confirmed {
	return web.Invalid("code", "The provided two factor authentication code was invalid.")
}
```

Calling `Enable` again before then starts over with a new secret, and `SetupOf` returns the current one again, such as when the user reloads the page. Once it's confirmed, `Enable` returns `twofactor.ErrAlreadyEnabled`. `Disable` turns it off and deletes the secret and recovery codes, and `IsEnabled` tells you whether a user has it on.

Every function is generic over the model, so a model other than your user, like an `Admin`, may have two-factor authentication too. Authenticator apps show each account by its `TwoFactorLabel() string` method when the model has one, or else by its `Email` field.

### Checking a code

`Verify` reports whether a code is the user's current code. It accepts the codes of `TWOFACTOR_WINDOW` steps on either side for clocks that drift, and each code only once: it stores the time step of the last code it accepted, and rejects that code and every earlier one afterwards, so someone who sees a code over the user's shoulder can't use it again.

```go
ok, err := twofactor.Verify(r, user, form.Code)
```

## Logging in

After a user enters the right password, a user with two-factor authentication must also enter a code. In your login handler, check the password with `auth.Validate`, then call `twofactor.Challenge` before you log the user in. When it returns `true`, the user isn't logged in yet: the session remembers them until they enter a code, and `ChallengeResponse` sends them to the challenge page (or tells a JSON client `{"two_factor": true}`):

```go
func Store(r *web.Request) *web.Response {
	form, err := r.Validate[Login]()
	if err != nil {
		return web.Fail(err)
	}

	user, err := auth.Validate[models.User](r, form.Email, form.Password)
	if err != nil {
		return web.Fail(err)
	}
	if user == nil {
		return web.Invalid("email", "These credentials do not match our records.")
	}

	challenged, err := twofactor.Challenge(r, user, form.Remember)
	if err != nil {
		return web.Fail(err)
	}
	if challenged {
		return twofactor.ChallengeResponse(r)
	}

	if err := auth.Login(r, user, form.Remember); err != nil {
		return web.Fail(err)
	}

	return auth.RedirectIntendedRoute("dashboard")
}
```

The challenge page, `GET /two-factor-challenge`, posts a `code` or a `recovery_code` to `POST /two-factor-challenge`. A right one logs the user in with the "remember me" choice of their login and sends them to the page they intended to visit, or else to `Config.Home`, the route named `dashboard`, the route named `home`, or `/`. A JSON client gets `204 No Content`. A wrong one sends the user back with an error on the field. Each pending login may try `TWOFACTOR_CHALLENGE_LIMIT` times a minute from one IP address, and has `TWOFACTOR_CHALLENGE_TIMEOUT` seconds to finish before the user must enter their password again.

## Recovery codes

Recovery codes let a user who lost their phone log in. `Enable` generates eight; each works once. Show them with `RecoveryCodes`, and replace them all with `RegenerateRecoveryCodes`:

```go
codes, err := twofactor.RegenerateRecoveryCodes(r, user)
```

The challenge accepts them in its `recovery_code` field. To accept one yourself, call `UseRecoveryCode`, which removes the code it accepts.

## Confirming passwords

Laravel Go has no `password.confirm` middleware yet, so the package brings one. `twofactor.RequirePassword` asks the logged-in user for their password before a sensitive page, then lets them through for `TWOFACTOR_PASSWORD_TIMEOUT` seconds:

```go
route.Middleware(auth.Authenticate{}, twofactor.RequirePassword{}).Group(func(route *routing.Router) {
	route.Get("/settings/security", security.Show)
})
```

A browser goes to the route named `password.confirm` if your application has one, or else to the package's `GET /user/confirm-password`, and comes back once the password is right. A JSON request gets `423 Locked`. If you check the password yourself, call `twofactor.ConfirmPassword(r)` afterwards. The confirmation is stored in the session under `auth.password_confirmed_at`, as Laravel does in PHP.

## Routes

Unless `TWOFACTOR_ROUTES` is `false`, the package adds these routes to the web group. Their paths are Fortify's, so a frontend written for Fortify works with them. The management routes need a logged-in user who confirmed their password; they answer a JSON request with JSON, and a form by redirecting back with a `status` flashed, as Fortify does:

| Method | Path | Name | Does |
| --- | --- | --- | --- |
| `GET` | `/two-factor-challenge` | `twofactor.challenge` | Shows the login challenge |
| `POST` | `/two-factor-challenge` | `twofactor.challenge.store` | Checks `code` or `recovery_code` and logs in |
| `GET` | `/user/confirm-password` | `twofactor.password.confirm` | Shows the password confirmation |
| `POST` | `/user/confirm-password` | `twofactor.password.confirm.store` | Checks `password` |
| `POST` | `/user/two-factor-authentication` | `twofactor.enable` | `Enable`; status `two-factor-authentication-enabled` |
| `POST` | `/user/confirmed-two-factor-authentication` | `twofactor.confirm` | `Confirm` with `code`; status `two-factor-authentication-confirmed` |
| `DELETE` | `/user/two-factor-authentication` | `twofactor.disable` | `Disable`; status `two-factor-authentication-disabled` |
| `GET` | `/user/two-factor-qr-code` | `twofactor.qr-code` | `{"svg": "...", "url": "otpauth://..."}` |
| `GET` | `/user/two-factor-secret-key` | `twofactor.secret-key` | `{"secretKey": "..."}` |
| `GET` | `/user/two-factor-recovery-codes` | `twofactor.recovery-codes` | The recovery codes as a JSON array |
| `POST` | `/user/two-factor-recovery-codes` | `twofactor.recovery-codes.store` | `RegenerateRecoveryCodes`; status `recovery-codes-generated` |

## Views and Inertia

The challenge and the password confirmation render the package's views `twofactor::challenge` and `twofactor::confirm-password`. Neither receives data. To change them, copy them into your application and edit them:

```shell
laravel vendor:publish twofactor challenge
laravel vendor:publish twofactor confirm-password
```

An Inertia application renders its own pages instead:

```go
twofactor.New(twofactor.ForUser[models.User], func(cfg *twofactor.Config) {
	cfg.Views.Challenge = func(r *web.Request) *web.Response {
		return inertia.Render("Auth/TwoFactorChallenge")
	}
	cfg.Views.ConfirmPassword = func(r *web.Request) *web.Response {
		return inertia.Render("Auth/ConfirmPassword")
	}
})
```

## Events

The package dispatches these events, generic over the model or user type:

| Event | When |
| --- | --- |
| `Enabled[M]` | `Enable` gives a model a new secret. |
| `Confirmed[M]` | `Confirm` turns two-factor authentication on. |
| `Disabled[M]` | `Disable` turns it off. |
| `RecoveryCodesRegenerated[M]` | `RegenerateRecoveryCodes` replaces the codes. |
| `RecoveryCodeUsed[M]` | A recovery code is used; `Remaining` says how many are left. |
| `ChallengeFailed[U]` | The login challenge rejects a code or recovery code. |
| `ChallengePassed[U]` | The login challenge accepts one, before logging the user in. |

```go
laravel.Listen(func(ctx context.Context, e twofactor.Disabled[models.User]) error {
	slog.InfoContext(ctx, "two-factor authentication turned off", "user_id", e.Model.ID)

	return nil
}),
```

## Testing

`twofactor.CodeAt` computes the code an authenticator app would show, so tests can log in with it. Freeze the clock first, so the code stays current:

```go
func TestUsersLogInWithTheirCode(t *testing.T) {
	client := tests.New(t).Freeze()
	user := client.Create(factories.User)
	ctx := client.Context()

	setup, _ := twofactor.Enable(ctx, &user)
	code, _ := twofactor.CodeAt(setup.Secret, client.Now())
	twofactor.Confirm(ctx, &user, code)

	client.Post("/login", url.Values{"email": {user.Email}, "password": {"password"}}).
		AssertRedirect("/two-factor-challenge")

	// The code that confirmed can't be used again: move to the next one.
	client.Travel(30 * time.Second)
	code, _ = twofactor.CodeAt(setup.Secret, client.Now())

	client.Post("/two-factor-challenge", url.Values{"code": {code}}).
		AssertRedirect("/dashboard").
		AssertAuthenticatedAs(&user)
}
```

Run the package's own tests with `go mod tidy && go test ./...`. They include the RFC 6238 and RFC 4226 test vectors.

## Roadmap

- WebAuthn / passkeys as a second factor.
- Remembering a trusted device for a number of days.
- A command to disable two-factor authentication for a user who lost their phone and codes.
- Encrypting secrets with a key of their own, separate from `APP_KEY`.

## More packages

This package is one of crenspire's community packages for Laravel Go. See them all at [github.com/crenspire](https://github.com/crenspire).

## License

MIT. See [LICENSE](LICENSE).
