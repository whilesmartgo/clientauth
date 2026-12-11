package clientauth_test

import (
	"os"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/whilesmartgo/clientauth"
)

var ci = clientauth.Owner{Type: "project", ID: "p1"}

func newApp(t testing.TB, configure ...func(cfg *clientauth.Config)) *laraveltest.Client {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		url = "sqlite::memory:"
	}
	configure = append([]func(cfg *clientauth.Config){func(cfg *clientauth.Config) {
		cfg.Types = map[string]string{"ci": "pbt", "capture": "pbk"}
	}}, configure...)

	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Packages: []laravel.Package{clientauth.New(configure...)},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Middleware(clientauth.Require("runs:write")).Post("/runs", whoami)
				route.Middleware(clientauth.RequireType([]string{"capture"})).Post("/captures", whoami)
				route.Delete("/credentials/{id}", revoke)
			},
		},
	}, laraveltest.Env(map[string]string{"DATABASE_URL": url}), laraveltest.RefreshDatabase)
}

func whoami(r *web.Request) *web.Response {
	cred, ok := clientauth.Client(r)
	if !ok {
		return web.Text("no credential").WithStatus(500)
	}

	return web.JSON(map[string]string{"id": cred.ID, "type": cred.Type, "owner_id": cred.OwnerID})
}

func revoke(r *web.Request) *web.Response {
	if err := clientauth.From(r).Revoke(r, ci, r.PathValue("id")); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}
