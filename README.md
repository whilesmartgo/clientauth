# Client authentication

Credentials for machines that call a [Laravel for Go](https://laravel.com/go/docs) application: CI jobs, workers and other servers. Each credential has a type, an owner, scopes and an optional expiry. Secrets can be rotated with an overlap and revoked at once.

Works on PostgreSQL, MySQL, MariaDB and SQLite.

## Install

```shell
go get github.com/whilesmartgo/clientauth
```

List the package in `bootstrap/app.go`. It adds its migrations to `migrate`.

```go
Packages: []laravel.Package{
	clientauth.New(func(cfg *clientauth.Config) {
		cfg.Types = map[string]string{"ci": "pbt", "capture": "pbk"}
	}),
},
```

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `CLIENTAUTH_TYPES` | `default:wsk` | Credential types and the prefix each type's secrets start with, as `type:prefix` pairs separated by commas |
| `CLIENTAUTH_MAX_OVERLAP` | `24h` | The longest a replaced secret may keep working after a rotation |
| `CLIENTAUTH_TOUCH_INTERVAL` | `1m` | How often a credential's `last_used_at` is written |

`Config.Active` lets the application refuse a credential after its secret matches, for example when its owner is suspended.

## Issuing credentials

The application decides who may manage credentials for an owner and which scopes they may grant. The package keeps each credential inside its owner: another owner can't list, rotate or revoke it.

```go
owner := clientauth.Owner{Type: "project", ID: project.ID}
cred, secret, err := clientauth.From(r).Issue(r, owner, clientauth.Options{
	Type:   "ci",
	Name:   "GitHub Actions",
	Scopes: []string{"runs:write"},
})
```

Show `secret` once. Only its SHA-256 digest is stored. A secret reads `<prefix>_<id>_<secret>`, such as `pbt_01jf..._k3n...`, so secret scanners can match the prefix and the server finds the credential by its ID.

`List`, `Find`, `Rotate` and `Revoke` take the same owner. `Rotate(ctx, owner, id, overlap)` returns a new secret; the old one keeps working for `overlap`. Secrets from earlier rotations keep their own deadlines, and a zero overlap ends all of them.

## Protecting routes

```go
route.Middleware(clientauth.Require("runs:write")).Post("/runs", runs.Store)
route.Middleware(clientauth.RequireType([]string{"capture"}, "captures:write")).Post("/captures", captures.Store)
```

Inside the handler, `clientauth.Client(r)` returns the credential, so the handler scopes its queries to `cred.Owner()`.

Failures answer with [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem details, following [apicontract](https://github.com/whilesmartgo/apicontract):

| Status | `code` | When |
| --- | --- | --- |
| 401 | `invalid_credential` | The secret is missing, malformed, unknown, expired, revoked or refused by `Config.Active` |
| 403 | `insufficient_scope` | The credential is of another type or lacks a scope |
| 404 | `credential_not_found` | Management calls for a credential the owner doesn't hold or that no longer works |
| 422 | `invalid_credential_input` | An unknown type, or an invalid owner, name, scope, expiry or overlap |

Handlers that return these errors with `web.Fail` get the same responses.

## Tests

`go test ./...` runs on SQLite in memory. `make test` runs the suite on SQLite, PostgreSQL 17 and MySQL 8.4 in Docker.
