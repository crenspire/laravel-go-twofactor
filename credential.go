package twofactor

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/model"
)

// Credential is a row of the two_factor_authentications table: the secret
// and recovery codes of one model, usually a user. The secret and the
// recovery codes are decrypted when the row loads.
type Credential struct {
	ID int64 `json:"id"`
	// AuthenticatableType is the morph name of the model, as
	// model.MorphName returns it.
	AuthenticatableType string `json:"authenticatable_type"`
	// AuthenticatableID is the model's key, as text.
	AuthenticatableID string `json:"authenticatable_id"`
	// Secret is the base32 TOTP secret.
	Secret crypt.Encrypted[string] `json:"-"`
	// RecoveryCodes are the unused recovery codes.
	RecoveryCodes *crypt.Encrypted[[]string] `json:"-"`
	// ConfirmedAt is when the user confirmed the secret with a code, or nil
	// while two-factor authentication is still being set up.
	ConfirmedAt *time.Time `json:"confirmed_at"`
	// LastUsedTimestep is the time step of the last accepted code, so it
	// can't be used again, or nil.
	LastUsedTimestep *int64    `json:"-"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// TableName returns two_factor_authentications.
func (Credential) TableName() string { return "two_factor_authentications" }

// Confirmed reports whether the user confirmed the secret, which means
// two-factor authentication is on.
func (c Credential) Confirmed() bool { return c.ConfirmedAt != nil }

// Codes returns the unused recovery codes.
func (c Credential) Codes() []string {
	if c.RecoveryCodes == nil {
		return nil
	}

	return c.RecoveryCodes.Value
}

// Error is an error of the package that a user can cause, such as confirming
// two-factor authentication that was never enabled. It renders with its
// status code.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

// StatusCode returns the HTTP status the error renders with.
func (e *Error) StatusCode() int { return e.Status }

var (
	// ErrNotEnabled is returned for a model without two-factor
	// authentication, or, by [Confirm], without a pending setup.
	ErrNotEnabled error = &Error{Status: http.StatusConflict, Message: "Two-factor authentication isn't enabled."}
	// ErrAlreadyEnabled is returned by [Enable] for a model whose two-factor
	// authentication is already confirmed. Disable it first to start over.
	ErrAlreadyEnabled error = &Error{Status: http.StatusConflict, Message: "Two-factor authentication is already enabled."}
)

// Setup is what a user needs to add the account to an authenticator app:
// show the QR code, and the secret for typing it in by hand.
type Setup struct {
	// Secret is the base32 secret.
	Secret string
	// URI is the otpauth:// URI that the QR code holds.
	URI string
	// RecoveryCodes are the recovery codes. Ask the user to store them
	// somewhere safe.
	RecoveryCodes []string

	qrSize int
}

// QRCodeSVG returns an SVG image of a QR code holding [Setup.URI]. Render it
// as HTML without escaping, such as with template.HTML.
func (s Setup) QRCodeSVG() (string, error) {
	return QRCodeSVG(s.URI, s.qrSize)
}

// Labeled is implemented by models that name their account in authenticator
// apps, such as by email address. Models without it are labeled by their
// Email field when they have one, or else by their key.
type Labeled interface {
	TwoFactorLabel() string
}

// ref returns the morph name of M and the key of m, as the
// authenticatable_id column stores it.
func ref[M any](ctx context.Context, m *M) (string, any) {
	key := model.Keys([]M{*m})[0]
	if From(ctx).cfg.KeyType == KeyString {
		if s, ok := key.(fmt.Stringer); ok {
			key = s.String()
		} else if _, ok := key.(string); !ok {
			key = fmt.Sprint(key)
		}
	}

	return model.MorphName[M](), key
}

func query[M any](ctx context.Context, m *M) *model.Builder[Credential] {
	typ, key := ref(ctx, m)

	return model.Query[Credential]().WhereEq("authenticatable_type", typ).WhereEq("authenticatable_id", key)
}

// Find returns m's credential, or nil if m never enabled two-factor
// authentication.
func Find[M any](ctx context.Context, m *M) (*Credential, error) {
	c, err := query(ctx, m).First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &c, nil
}

// IsEnabled reports whether m has confirmed two-factor authentication, so
// logging in needs a code.
func IsEnabled[M any](ctx context.Context, m *M) (bool, error) {
	c, err := Find(ctx, m)

	return c != nil && c.Confirmed(), err
}

// Enable gives m a new secret and new recovery codes, and returns what the
// user needs to add the account to an authenticator app. Two-factor
// authentication stays off until [Confirm] accepts a code from the app.
// Calling Enable again before then starts over with a new secret. Enable
// returns [ErrAlreadyEnabled] once two-factor authentication is confirmed.
func Enable[M any](ctx context.Context, m *M) (Setup, error) {
	secret, err := GenerateSecret()
	if err != nil {
		return Setup{}, err
	}
	codes := GenerateRecoveryCodes()

	err = db.Transaction(ctx, func(ctx context.Context) error {
		existing, err := query(ctx, m).LockForUpdate().First(ctx)
		switch {
		case db.IsNotFound(err):
			typ, key := ref(ctx, m)
			now := date.Now(ctx)

			return db.Table("two_factor_authentications").Insert(ctx, db.Values{
				"authenticatable_type": typ,
				"authenticatable_id":   key,
				"secret":               crypt.NewEncrypted(secret),
				"recovery_codes":       crypt.NewEncrypted(codes),
				"created_at":           now,
				"updated_at":           now,
			})
		case err != nil:
			return err
		case existing.Confirmed():
			return ErrAlreadyEnabled
		}

		_, err = model.Query[Credential]().WhereEq("id", existing.ID).Update(ctx, db.Values{
			"secret":             secret,
			"recovery_codes":     codes,
			"confirmed_at":       nil,
			"last_used_timestep": nil,
		})

		return err
	})
	if err != nil {
		return Setup{}, err
	}

	if err := event.Dispatch(ctx, Enabled[M]{Model: *m}); err != nil {
		return Setup{}, err
	}

	return setupFor(ctx, m, secret, codes), nil
}

// SetupOf returns the setup of m's secret again, such as to show the QR code
// on a page the user reloads before confirming. It returns [ErrNotEnabled] if
// m has no secret.
func SetupOf[M any](ctx context.Context, m *M) (Setup, error) {
	c, err := Find(ctx, m)
	if err != nil {
		return Setup{}, err
	}
	if c == nil {
		return Setup{}, ErrNotEnabled
	}

	return setupFor(ctx, m, c.Secret.Value, c.Codes()), nil
}

func setupFor[M any](ctx context.Context, m *M, secret string, codes []string) Setup {
	cfg := From(ctx).cfg

	return Setup{
		Secret:        secret,
		URI:           OTPAuthURI(cfg.Issuer, label(m), secret),
		RecoveryCodes: codes,
		qrSize:        cfg.QRCodeSize,
	}
}

// label returns the account name of m in authenticator apps.
func label[M any](m *M) string {
	if l, ok := any(*m).(Labeled); ok {
		return l.TwoFactorLabel()
	}
	if l, ok := any(m).(Labeled); ok {
		return l.TwoFactorLabel()
	}
	v := reflect.ValueOf(m).Elem()
	if v.Kind() == reflect.Struct {
		if f := v.FieldByName("Email"); f.IsValid() && f.Kind() == reflect.String && f.String() != "" {
			return f.String()
		}
	}

	return fmt.Sprint(model.Keys([]M{*m})[0])
}

// Confirm turns on m's two-factor authentication when code is the current
// code of the secret that [Enable] gave it, and reports whether it was. It
// returns [ErrNotEnabled] if m has no secret, and true without checking the
// code again if m already confirmed it.
func Confirm[M any](ctx context.Context, m *M, code string) (bool, error) {
	c, err := Find(ctx, m)
	if err != nil {
		return false, err
	}
	if c == nil {
		return false, ErrNotEnabled
	}
	if c.Confirmed() {
		return true, nil
	}

	key, err := DecodeSecret(c.Secret.Value)
	if err != nil {
		return false, err
	}
	step, ok := matchTimestep(key, code, date.Now(ctx), From(ctx).cfg.Window, -1)
	if !ok {
		return false, nil
	}

	confirmed, err := model.Query[Credential]().
		WhereEq("id", c.ID).
		WhereNull("confirmed_at").
		Update(ctx, db.Values{"confirmed_at": date.Now(ctx), "last_used_timestep": step})
	if err != nil || confirmed == 0 {
		return confirmed > 0, err
	}

	return true, event.Dispatch(ctx, Confirmed[M]{Model: *m})
}

// Verify reports whether code is a current code of m's confirmed secret. A
// code is accepted within the configured window of 30-second steps, and only
// once: after Verify accepts a code, neither it nor any earlier code is
// accepted again. Verify returns false for a model without confirmed
// two-factor authentication.
func Verify[M any](ctx context.Context, m *M, code string) (bool, error) {
	c, err := Find(ctx, m)
	if err != nil || c == nil || !c.Confirmed() {
		return false, err
	}

	key, err := DecodeSecret(c.Secret.Value)
	if err != nil {
		return false, err
	}
	after := int64(-1)
	if c.LastUsedTimestep != nil {
		after = *c.LastUsedTimestep
	}
	step, ok := matchTimestep(key, code, date.Now(ctx), From(ctx).cfg.Window, after)
	if !ok {
		return false, nil
	}

	// Two requests with the same code race to record its step: only the
	// first update matches the row.
	updated, err := model.Query[Credential]().
		WhereEq("id", c.ID).
		WhereGroup(func(q *model.Builder[Credential]) *model.Builder[Credential] {
			return q.WhereNull("last_used_timestep").OrWhereLt("last_used_timestep", step)
		}).
		Update(ctx, db.Values{"last_used_timestep": step})

	return updated > 0, err
}

// UseRecoveryCode reports whether code is one of m's unused recovery codes,
// and removes it, so each code works once. It ignores case and surrounding
// spaces, and returns false for a model without confirmed two-factor
// authentication.
func UseRecoveryCode[M any](ctx context.Context, m *M, code string) (bool, error) {
	code = strings.ToLower(strings.TrimSpace(code))
	if code == "" {
		return false, nil
	}

	remaining := -1
	err := db.Transaction(ctx, func(ctx context.Context) error {
		c, err := query(ctx, m).LockForUpdate().First(ctx)
		if db.IsNotFound(err) {
			return nil
		}
		if err != nil || !c.Confirmed() {
			return err
		}

		codes := c.Codes()
		match := -1
		for i, stored := range codes {
			if subtle.ConstantTimeCompare([]byte(stored), []byte(code)) == 1 && match < 0 {
				match = i
			}
		}
		if match < 0 {
			return nil
		}

		left := append(append([]string{}, codes[:match]...), codes[match+1:]...)
		if _, err := model.Query[Credential]().WhereEq("id", c.ID).Update(ctx, db.Values{"recovery_codes": left}); err != nil {
			return err
		}
		remaining = len(left)

		return nil
	})
	if err != nil || remaining < 0 {
		return false, err
	}

	return true, event.Dispatch(ctx, RecoveryCodeUsed[M]{Model: *m, Remaining: remaining})
}

// RecoveryCodes returns m's unused recovery codes. It returns
// [ErrNotEnabled] if m has no secret.
func RecoveryCodes[M any](ctx context.Context, m *M) ([]string, error) {
	c, err := Find(ctx, m)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, ErrNotEnabled
	}

	return c.Codes(), nil
}

// RegenerateRecoveryCodes replaces m's recovery codes with
// [RecoveryCodeCount] new ones and returns them. It returns [ErrNotEnabled]
// if m has no secret.
func RegenerateRecoveryCodes[M any](ctx context.Context, m *M) ([]string, error) {
	codes := GenerateRecoveryCodes()
	updated, err := query(ctx, m).Update(ctx, db.Values{"recovery_codes": codes})
	if err != nil {
		return nil, err
	}
	if updated == 0 {
		return nil, ErrNotEnabled
	}

	return codes, event.Dispatch(ctx, RecoveryCodesRegenerated[M]{Model: *m})
}

// Disable removes m's secret and recovery codes, which turns two-factor
// authentication off. Disabling a model without it does nothing.
func Disable[M any](ctx context.Context, m *M) error {
	deleted, err := query(ctx, m).Delete(ctx)
	if err != nil || deleted == 0 {
		return err
	}

	return event.Dispatch(ctx, Disabled[M]{Model: *m})
}
