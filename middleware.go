package clientauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
)

type principalKey struct{}

func FromContext(ctx context.Context) (Client, bool) {
	client, ok := ctx.Value(principalKey{}).(Client)
	return client, ok
}

func (s Store) Require(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, secret, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || secret == "" || len(r.Header.Values("Authorization")) != 1 {
			problem(w, http.StatusUnauthorized)
			return
		}
		client, err := s.lookup(r.Context(), secret)
		if errors.Is(err, ErrInactive) {
			problem(w, http.StatusUnauthorized)
			return
		}
		if err != nil {
			problem(w, http.StatusServiceUnavailable)
			return
		}
		if !slices.Contains(client.Scopes, scope) {
			problem(w, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, client)))
	})
}

func problem(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/problem+json")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Title  string `json:"title"`
		Status int    `json:"status"`
	}{http.StatusText(status), status})
}
