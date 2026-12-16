package twofactor

// The package dispatches these events with event.Dispatch. M is the model the
// functions were called with, usually your User; U is the user type of
// [ForUser]. Listen for them as for any event:
//
//	laravel.Listen(func(ctx context.Context, e twofactor.Disabled[models.User]) error {
//		return mail.Send(ctx, e.Model.Email, emails.TwoFactorDisabled{})
//	})

// Enabled is dispatched when [Enable] gives a model a new secret, before the
// user confirms it with a code.
type Enabled[M any] struct {
	Model M
}

// Confirmed is dispatched when [Confirm] accepts the first code, which turns
// two-factor authentication on.
type Confirmed[M any] struct {
	Model M
}

// Disabled is dispatched when [Disable] removes a model's two-factor
// authentication.
type Disabled[M any] struct {
	Model M
}

// RecoveryCodesRegenerated is dispatched when [RegenerateRecoveryCodes]
// replaces a model's recovery codes.
type RecoveryCodesRegenerated[M any] struct {
	Model M
}

// RecoveryCodeUsed is dispatched when [UseRecoveryCode] accepts a recovery
// code. Remaining is how many codes the model has left, so a listener may
// warn the user when they run low.
type RecoveryCodeUsed[M any] struct {
	Model     M
	Remaining int
}

// ChallengeFailed is dispatched when the login challenge rejects a code or a
// recovery code. RecoveryCode reports which one the user sent.
type ChallengeFailed[U any] struct {
	User         U
	RecoveryCode bool
}

// ChallengePassed is dispatched when the login challenge accepts a code or a
// recovery code, right before the user is logged in.
type ChallengePassed[U any] struct {
	User         U
	RecoveryCode bool
}
