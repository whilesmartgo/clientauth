// Package migrations creates the tables that clientauth stores credentials in.
package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// All lists the package's migrations in the order they run.
var All = []db.Migration{
	{Name: "2026_12_11_000000_create_client_credentials_table", Run: createClientCredentialsTable},
	{Name: "2026_12_11_000001_create_client_credential_grace_table", Run: createClientCredentialGraceTable},
}

func createClientCredentialsTable(ctx context.Context) error {
	return schema.Create(ctx, "client_credentials", func(table *schema.Blueprint) {
		table.ULID("id").Primary()
		table.String("type").Length(32)
		table.String("owner_type").Length(64)
		table.String("owner_id").Length(128)
		table.String("name")
		table.JSON("scopes")
		table.String("secret_digest").Length(64)
		table.Timestamp("expires_at").Nullable()
		table.Timestamp("last_used_at").Nullable()
		table.Timestamp("revoked_at").Nullable()
		table.Timestamps()
		table.Index("owner_type", "owner_id", "type")
	})
}

func createClientCredentialGraceTable(ctx context.Context) error {
	return schema.Create(ctx, "client_credential_grace", func(table *schema.Blueprint) {
		table.ID()
		table.ULID("credential_id")
		table.String("secret_digest").Length(64)
		table.Timestamp("expires_at")
		table.Foreign("credential_id").References("client_credentials", "id").CascadeOnDelete()
		table.Index("credential_id", "expires_at")
	})
}
