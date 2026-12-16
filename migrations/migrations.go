// Package migrations creates the table that stores two-factor
// authentication secrets and recovery codes.
package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// For returns the package's migrations, with the authenticatable_id column
// created as keyType ("int", "uuid", or "string").
func For(keyType string) []db.Migration {
	return []db.Migration{
		{Name: "2026_12_15_000001_create_two_factor_authentications_table", Run: createTwoFactorAuthenticationsTable(keyType)},
	}
}

func createTwoFactorAuthenticationsTable(keyType string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		return schema.Create(ctx, "two_factor_authentications", func(table *schema.Blueprint) {
			table.ID()
			table.String("authenticatable_type")
			switch keyType {
			case "uuid":
				table.UUID("authenticatable_id")
			case "string":
				table.String("authenticatable_id")
			default:
				table.BigInteger("authenticatable_id")
			}
			// The secret and the recovery codes are encrypted with APP_KEY,
			// so they're text: ciphertext is longer than the value.
			table.Text("secret")
			table.Text("recovery_codes").Nullable()
			table.Timestamp("confirmed_at").Nullable()
			// The time step of the last accepted code, so it can't be
			// used again.
			table.BigInteger("last_used_timestep").Nullable()
			table.Timestamps()
			table.Unique("authenticatable_type", "authenticatable_id")
		})
	}
}
