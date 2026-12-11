package clientauth_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"

	"github.com/whilesmartgo/clientauth"
)

func issue(t *testing.T, client *laraveltest.Client, typ string, scopes ...string) (clientauth.Credential, string) {
	t.Helper()
	cred, secret, err := clientauth.From(client.Context()).Issue(client.Context(), ci, clientauth.Options{Type: typ, Name: "build", Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}

	return cred, secret
}

func TestASecretNamesItsTypeAndCallsScopedRoutes(t *testing.T) {
	client := newApp(t)
	cred, secret := issue(t, client, "ci", "runs:write")

	if !strings.HasPrefix(secret, "pbt_"+strings.ToLower(cred.ID)+"_") {
		t.Fatalf("secret %q does not start with the type prefix and id", secret)
	}
	client.WithToken(secret).PostJSON("/api/runs", nil).AssertOK().
		AssertJSONPath("id", cred.ID).AssertJSONPath("type", "ci").AssertJSONPath("owner_id", "p1")
	client.AssertDatabaseMissing("client_credentials", map[string]any{"secret_digest": secret})
}

func TestRequestsWithoutAWorkingSecretAreRefused(t *testing.T) {
	client := newApp(t)
	_, secret := issue(t, client, "ci", "runs:write")
	other := "pbk" + strings.TrimPrefix(secret, "pbt")
	tampered := secret[:len(secret)-1] + map[bool]string{true: "b", false: "a"}[strings.HasSuffix(secret, "a")]

	for name, token := range map[string]string{
		"missing":             "",
		"malformed":           "pbt_nope",
		"wrong secret":        tampered,
		"type prefix swapped": other,
		"unknown prefix":      "zzz" + strings.TrimPrefix(secret, "pbt"),
	} {
		t.Run(name, func(t *testing.T) {
			client.WithToken(token).PostJSON("/api/runs", nil).AssertUnauthorized().
				AssertHeader("WWW-Authenticate", "Bearer").
				AssertHeader("Content-Type", "application/problem+json").
				AssertJSONPath("code", "invalid_credential")
		})
	}
}

func TestScopesAndTypesAreEnforced(t *testing.T) {
	client := newApp(t)
	_, reader := issue(t, client, "ci", "runs:read")
	_, capture := issue(t, client, "capture", "runs:write")

	client.WithToken(reader).PostJSON("/api/runs", nil).AssertForbidden().AssertJSONPath("code", "insufficient_scope")
	_, ciKey := issue(t, client, "ci", "runs:write")
	client.WithToken(ciKey).PostJSON("/api/captures", nil).AssertForbidden()
	client.WithToken(capture).PostJSON("/api/captures", nil).AssertOK()
}

func TestRotationKeepsTheOldSecretOnlyForTheOverlap(t *testing.T) {
	client := newApp(t).Freeze()
	ctx := client.Context()
	clients := clientauth.From(ctx)
	cred, first := issue(t, client, "ci", "runs:write")

	second, err := clients.Rotate(ctx, ci, cred.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	client.WithToken(first).PostJSON("/api/runs", nil).AssertOK()
	client.WithToken(second).PostJSON("/api/runs", nil).AssertOK()

	third, err := clients.Rotate(ctx, ci, cred.ID, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	client.WithToken(first).PostJSON("/api/runs", nil).AssertOK()
	client.WithToken(second).PostJSON("/api/runs", nil).AssertOK()

	client.Travel(time.Hour)
	client.WithToken(first).PostJSON("/api/runs", nil).AssertUnauthorized()
	client.WithToken(second).PostJSON("/api/runs", nil).AssertOK()
	client.WithToken(third).PostJSON("/api/runs", nil).AssertOK()

	fourth, err := clients.Rotate(ctx, ci, cred.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	client.WithToken(second).PostJSON("/api/runs", nil).AssertUnauthorized()
	client.WithToken(third).PostJSON("/api/runs", nil).AssertUnauthorized()
	client.WithToken(fourth).PostJSON("/api/runs", nil).AssertOK()

	if _, err := clients.Rotate(ctx, ci, cred.ID, 25*time.Hour); !errors.Is(err, clientauth.ErrInput) {
		t.Fatalf("overlap above the maximum: got %v", err)
	}
}

func TestOnlyTheOwnerManagesACredential(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	clients := clientauth.From(ctx)
	cred, secret := issue(t, client, "ci", "runs:write")
	stranger := clientauth.Owner{Type: "project", ID: "p2"}

	if _, err := clients.Rotate(ctx, stranger, cred.ID, 0); !errors.Is(err, clientauth.ErrNotFound) {
		t.Fatalf("foreign rotation: %v", err)
	}
	if err := clients.Revoke(ctx, stranger, cred.ID); !errors.Is(err, clientauth.ErrNotFound) {
		t.Fatalf("foreign revocation: %v", err)
	}
	if listed, err := clients.List(ctx, stranger); err != nil || len(listed) != 0 {
		t.Fatalf("stranger listed %v, %v", listed, err)
	}
	client.WithToken(secret).PostJSON("/api/runs", nil).AssertOK()
}

func TestRevokingEndsEverySecretIncludingTheOverlap(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	clients := clientauth.From(ctx)
	cred, first := issue(t, client, "ci", "runs:write")
	second, err := clients.Rotate(ctx, ci, cred.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	if err := clients.Revoke(ctx, ci, cred.ID); err != nil {
		t.Fatal(err)
	}
	client.WithToken(first).PostJSON("/api/runs", nil).AssertUnauthorized()
	client.WithToken(second).PostJSON("/api/runs", nil).AssertUnauthorized()
	if _, err := clients.Rotate(ctx, ci, cred.ID, 0); !errors.Is(err, clientauth.ErrNotFound) {
		t.Fatalf("rotated a revoked credential: %v", err)
	}
	listed, err := clients.List(ctx, ci)
	if err != nil || len(listed) != 1 || listed[0].RevokedAt == nil {
		t.Fatalf("list after revoke: %+v, %v", listed, err)
	}
}

func TestCredentialsStopAtTheirExpiry(t *testing.T) {
	client := newApp(t).Freeze()
	ctx := client.Context()
	expires := client.Now().Add(time.Hour)
	_, secret, err := clientauth.From(ctx).Issue(ctx, ci, clientauth.Options{Type: "ci", Name: "nightly", Scopes: []string{"runs:write"}, ExpiresAt: &expires})
	if err != nil {
		t.Fatal(err)
	}

	client.WithToken(secret).PostJSON("/api/runs", nil).AssertOK()
	client.Travel(time.Hour)
	client.WithToken(secret).PostJSON("/api/runs", nil).AssertUnauthorized()
}

func TestTheHostCanRefuseACredentialWhoseOwnerIsGone(t *testing.T) {
	client := newApp(t, func(cfg *clientauth.Config) {
		cfg.Active = func(_ context.Context, cred clientauth.Credential) error {
			if cred.OwnerID == "p1" {
				return clientauth.ErrInvalid
			}

			return nil
		}
	})
	_, secret := issue(t, client, "ci", "runs:write")

	client.WithToken(secret).PostJSON("/api/runs", nil).AssertUnauthorized()
}

func TestLastUseIsRecordedAtMostOncePerInterval(t *testing.T) {
	client := newApp(t).Freeze()
	cred, secret := issue(t, client, "ci", "runs:write")

	client.WithToken(secret).PostJSON("/api/runs", nil).AssertOK()
	first := client.Now()
	client.AssertDatabaseHas("client_credentials", map[string]any{"id": cred.ID, "last_used_at": first})
	client.Travel(30 * time.Second)
	client.WithToken(secret).PostJSON("/api/runs", nil).AssertOK()
	client.AssertDatabaseHas("client_credentials", map[string]any{"id": cred.ID, "last_used_at": first})
	client.Travel(30 * time.Second)
	client.WithToken(secret).PostJSON("/api/runs", nil).AssertOK()
	client.AssertDatabaseHas("client_credentials", map[string]any{"id": cred.ID, "last_used_at": client.Now()})
}

func TestInvalidSettingsStopTheApplication(t *testing.T) {
	for name, types := range map[string]map[string]string{
		"shared prefix": {"ci": "pbt", "capture": "pbt"},
		"bad prefix":    {"ci": "PB-T"},
		"no types":      {},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := laravel.New(laravel.Options{
				Config:   laraveltest.Config(),
				Env:      config.NewEnv(nil),
				Packages: []laravel.Package{clientauth.New(func(cfg *clientauth.Config) { cfg.Types = types })},
			})
			if err == nil || !strings.Contains(err.Error(), "clientauth") {
				t.Fatalf("got %v, want a clientauth startup error", err)
			}
		})
	}
}

func TestHandlersThatFailWithAPackageErrorAnswerWithItsProblem(t *testing.T) {
	client := newApp(t)
	cred, _ := issue(t, client, "ci", "runs:write")

	client.Delete("/api/credentials/" + cred.ID).AssertNoContent()
	client.Delete("/api/credentials/"+cred.ID).AssertNotFound().
		AssertHeader("Content-Type", "application/problem+json").
		AssertJSONPath("code", "credential_not_found")
}
