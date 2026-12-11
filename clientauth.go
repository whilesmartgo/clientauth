// Package clientauth issues and checks credentials that machines use to call
// a Laravel application: CI jobs, workers and other servers.
package clientauth

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/web"

	"github.com/whilesmartgo/clientauth/migrations"
)

// Config is the package's settings.
type Config struct {
	// Types maps each credential type the application issues to the prefix
	// its secrets start with, so people and secret scanners can tell what a
	// leaked value is. CLIENTAUTH_TYPES sets it as type:prefix pairs
	// separated by commas; the default is default:wsk.
	Types map[string]string
	// MaxOverlap caps how long a replaced secret keeps working after a
	// rotation. CLIENTAUTH_MAX_OVERLAP sets it; the default is 24h.
	MaxOverlap time.Duration
	// TouchInterval is how stale last_used_at may get before a request
	// writes it again. CLIENTAUTH_TOUCH_INTERVAL sets it; the default is 1m.
	TouchInterval time.Duration
	// Active, when set, runs after a secret matches and may refuse the
	// credential, for example because its owner was suspended or deleted.
	// Return an error to refuse; ErrInvalid answers 401.
	Active func(ctx context.Context, credential Credential) error
}

// Clients is the package. Install it with laravel.Options.Packages.
type Clients struct {
	configure []func(cfg *Config)
	cfg       Config
	prefixes  map[string]string
}

// New returns the package. Each configure function changes the settings
// read from the environment.
func New(configure ...func(cfg *Config)) *Clients {
	return &Clients{configure: configure}
}

var (
	typePattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	prefixPattern = regexp.MustCompile(`^[a-z][a-z0-9]{1,15}$`)
)

// Register installs the package in an application.
func (c *Clients) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		Types:         env.Value("CLIENTAUTH_TYPES", map[string]string{"default": "wsk"}, parseTypes),
		MaxOverlap:    env.Value("CLIENTAUTH_MAX_OVERLAP", 24*time.Hour, time.ParseDuration),
		TouchInterval: env.Value("CLIENTAUTH_TOUCH_INTERVAL", time.Minute, time.ParseDuration),
	}
	for _, change := range c.configure {
		change(&cfg)
	}
	prefixes := make(map[string]string, len(cfg.Types))
	for _, name := range slices.Sorted(maps.Keys(cfg.Types)) {
		prefix := cfg.Types[name]
		if !typePattern.MatchString(name) || !prefixPattern.MatchString(prefix) {
			return fmt.Errorf("clientauth: type %q with prefix %q: types are lowercase words and prefixes are 2 to 16 lowercase letters or digits", name, prefix)
		}
		if other, taken := prefixes[prefix]; taken {
			return fmt.Errorf("clientauth: types %q and %q share the prefix %q", other, name, prefix)
		}
		prefixes[prefix] = name
	}
	if len(prefixes) == 0 {
		return errors.New("clientauth: configure at least one credential type")
	}
	if cfg.MaxOverlap < 0 || cfg.TouchInterval < 0 {
		return errors.New("clientauth: CLIENTAUTH_MAX_OVERLAP and CLIENTAUTH_TOUCH_INTERVAL may not be negative")
	}
	c.cfg, c.prefixes = cfg, prefixes
	app.Services(c)
	app.Migrations(migrations.All...)
	app.Errors(web.Errors{Render: render})

	return nil
}

// From returns the Clients that ctx's application installed.
func From(ctx context.Context) *Clients {
	return laravel.ServicesOf[*Clients](ctx)
}

func parseTypes(value string) (map[string]string, error) {
	types := map[string]string{}
	for pair := range strings.SplitSeq(value, ",") {
		name, prefix, ok := strings.Cut(strings.TrimSpace(pair), ":")
		if !ok || name == "" || prefix == "" {
			return nil, errors.New("isn't a list of type:prefix pairs")
		}
		if _, dup := types[name]; dup {
			return nil, fmt.Errorf("names the type %q twice", name)
		}
		types[name] = prefix
	}

	return types, nil
}
