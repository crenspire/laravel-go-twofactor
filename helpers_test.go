package twofactor_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	"github.com/crenspire/laravel-go-twofactor"
)

// User is the test application's user model.
type User struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Email         string    `json:"email"`
	Password      string    `json:"-"`
	RememberToken *string   `json:"-"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (u User) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string   { return u.Password }

func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}

	return *u.RememberToken
}

func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.String("email").Unique()
		table.String("password")
		table.RememberToken()
		table.Timestamps()
	})
}

// loginForm is the test application's login form.
type loginForm struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Remember bool   `json:"remember"`
}

// login is the test application's login handler, which challenges users
// with two-factor authentication.
func login(r *web.Request) *web.Response {
	form, err := r.Bind[loginForm]()
	if err != nil {
		return web.Fail(err)
	}

	user, err := auth.Validate[User](r, form.Email, form.Password)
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

	return web.RedirectRoute("dashboard")
}

func newApp(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:", "APP_NAME": "Acme"}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{twofactor.New(twofactor.ForUser[User])},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				ok := func(r *web.Request) *web.Response { return web.Text("ok") }

				route.Get("/login", ok).Name("login")
				route.Post("/login", login)
				route.Get("/dashboard", ok).Name("dashboard").Middleware(auth.Authenticate{})
				route.Get("/secret", ok).Middleware(auth.Authenticate{}, twofactor.RequirePassword{})
			},
		},
	}, with...)
}

func createUser(t testing.TB, ctx context.Context, email string) User {
	t.Helper()

	hashed, err := hash.Make(ctx, "password")
	must(t, err)
	user := User{Name: "Taylor", Email: email, Password: hashed}
	must(t, model.Create(ctx, &user))

	return user
}

// enabledUser creates a user with confirmed two-factor authentication, and
// returns its setup.
func enabledUser(t testing.TB, client *laraveltest.Client, email string) (User, twofactor.Setup) {
	t.Helper()

	ctx := client.Context()
	user := createUser(t, ctx, email)
	setup, err := twofactor.Enable(ctx, &user)
	must(t, err)
	confirmed, err := twofactor.Confirm(ctx, &user, code(t, setup.Secret, client.Now()))
	must(t, err)
	if !confirmed {
		t.Fatal("the current code didn't confirm two-factor authentication")
	}

	return user, setup
}

func code(t testing.TB, secret string, at time.Time) string {
	t.Helper()

	c, err := twofactor.CodeAt(secret, at)
	must(t, err)

	return c
}

func must(t testing.TB, err error) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}
}

func check(t testing.TB, got bool, err error, want bool) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}
