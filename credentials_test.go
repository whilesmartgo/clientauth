package clientauth_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	clientauth "github.com/whilesmartgo/clientauth"
)

func TestCredentialLifecycle(t *testing.T) {
	db := testDB(t)
	store := clientauth.Store{DB: db}
	ctx := t.Context()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	owner := clientauth.Owner{Organization: "org", Project: "app", Environment: "test"}
	id, key, err := store.Issue(ctx, owner, []string{"wraps:create"})
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, ok := clientauth.FromContext(r.Context())
		if !ok || client.Owner != owner || client.ID != id {
			t.Error("incorrect principal")
		}
		w.WriteHeader(http.StatusCreated)
	})
	check := func(key, scope string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/wraps", nil)
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		store.Require(scope, next).ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("got %d, want %d", w.Code, want)
		}
	}
	check("", "wraps:create", 401)
	check(key, "wraps:create", 201)
	check(key, "keys:issue", 403)
	for _, other := range []clientauth.Owner{
		{Organization: "other", Project: "app", Environment: "test"},
		{Organization: "org", Project: "other", Environment: "test"},
		{Organization: "org", Project: "app", Environment: "prod"},
	} {
		if _, err := store.Rotate(ctx, other, id); !errors.Is(err, clientauth.ErrInactive) {
			t.Fatalf("foreign rotation: %v", err)
		}
		if err := store.Revoke(ctx, other, id); !errors.Is(err, clientauth.ErrInactive) {
			t.Fatalf("foreign revocation: %v", err)
		}
	}
	replacement, err := store.Rotate(ctx, owner, id)
	if err != nil {
		t.Fatal(err)
	}
	check(key, "wraps:create", 401)
	check(replacement, "wraps:create", 201)
	if err := store.Revoke(ctx, owner, id); err != nil {
		t.Fatal(err)
	}
	check(replacement, "wraps:create", 401)
	if _, err := store.Rotate(ctx, owner, id); !errors.Is(err, clientauth.ErrInactive) {
		t.Fatalf("rotated revoked key: %v", err)
	}
}
