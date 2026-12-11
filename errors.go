package clientauth

import (
	"errors"
	"net/http"

	"github.com/whilesmartgo/apicontract"
	"go.laravel.com/web"
)

// Error is a credential failure with an HTTP status and a stable problem
// code.
type Error struct {
	status int
	code   string
	text   string
}

func (e *Error) Error() string { return e.text }

// StatusCode is the HTTP status the error answers with.
func (e *Error) StatusCode() int { return e.status }

// Code is the stable problem code.
func (e *Error) Code() string { return e.code }

var (
	// ErrInvalid is a request without a working credential: missing,
	// malformed, unknown, expired, revoked or refused by Config.Active.
	ErrInvalid = &Error{http.StatusUnauthorized, "invalid_credential", "The credential is missing, expired or revoked."}
	// ErrScope is a working credential of the wrong type or without a scope
	// the route needs.
	ErrScope = &Error{http.StatusForbidden, "insufficient_scope", "The credential does not allow this action."}
	// ErrNotFound is a credential the owner does not hold, or one that is
	// revoked or expired and can no longer change.
	ErrNotFound = &Error{http.StatusNotFound, "credential_not_found", "No active credential with that ID belongs to this owner."}
	// ErrInput is an unknown type or an invalid owner, name, scope, expiry
	// or overlap.
	ErrInput = &Error{http.StatusUnprocessableEntity, "invalid_credential_input", "The credential's type, owner, name, scopes, expiry or overlap are not valid."}
)

// Problem returns err as an RFC 9457 problem response when it is a
// clientauth error, and nil otherwise.
func Problem(err error) *web.Response {
	var e *Error
	if !errors.As(err, &e) {
		return nil
	}
	res := web.JSON(apicontract.NewProblem(e.status, e.code, e.text)).
		WithStatus(e.status).
		WithHeader("Content-Type", apicontract.ProblemContentType)
	if e.status == http.StatusUnauthorized {
		res = res.WithHeader("WWW-Authenticate", "Bearer")
	}

	return res
}

func render(_ *web.Request, err error) *web.Response {
	return Problem(err)
}
