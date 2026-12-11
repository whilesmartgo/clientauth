package clientauth

import (
	"context"
	"slices"

	"go.laravel.com/web"
)

type credentialKey struct{}

// Client returns the credential that authenticated the request, when a
// Require middleware let it through.
func Client(ctx context.Context) (Credential, bool) {
	cred, ok := ctx.Value(credentialKey{}).(Credential)

	return cred, ok
}

// Require authenticates the request's bearer secret and lets it through when
// the credential holds every scope. Missing or failing secrets answer 401
// and missing scopes 403, as problem details.
func Require(scopes ...string) web.Middleware {
	return requirement{scopes: scopes}
}

// RequireType is Require for credentials of the given types only.
func RequireType(types []string, scopes ...string) web.Middleware {
	return requirement{types: types, scopes: scopes}
}

type requirement struct {
	types  []string
	scopes []string
}

func (m requirement) Handle(r *web.Request, next web.Next) *web.Response {
	cred, err := From(r).Authenticate(r, r.BearerToken())
	if err != nil {
		return failure(err)
	}
	if (len(m.types) > 0 && !slices.Contains(m.types, cred.Type)) || !cred.Can(m.scopes...) {
		return failure(ErrScope)
	}

	return next(r.WithContext(context.WithValue(r.Context(), credentialKey{}, cred)))
}

func failure(err error) *web.Response {
	if res := Problem(err); res != nil {
		return res
	}

	return web.Fail(err)
}
