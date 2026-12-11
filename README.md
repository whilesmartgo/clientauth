# Client authentication

Bind a server credential to one organization, project, and environment. Run `Store.Migrate` during application migration. Pass the application's SQL connection to the store.

```go
store := clientauth.Store{DB: db}
owner := clientauth.Owner{Organization: orgID, Project: projectID, Environment: envID}
id, secret, err := store.Issue(ctx, owner, []string{"wraps:create"})
```

Return the secret once over HTTPS and retain the ID for rotation or revocation. The host must authorize credential management and select the owner and permitted scopes before calling the store.

Wrap a protected HTTP handler with `store.Require("wraps:create", handler)`. Inside the handler, read the authenticated owner with `clientauth.FromContext(r.Context())` and use it to scope resource queries. A rotated key stops working immediately. Revoked credentials cannot be rotated.

## Tests

Run `make test` with Docker Compose. Each run starts a fresh MySQL 8.4 database and executes this package’s Go tests.
