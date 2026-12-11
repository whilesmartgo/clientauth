package clientauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

// Owner is the record a credential acts for, such as a project or an
// organization. The host decides what the types mean.
type Owner struct {
	Type string
	ID   string
}

// Credential is a machine credential. Its secret is never stored.
type Credential struct {
	ID           string            `json:"id" db:",ulid"`
	Type         string            `json:"type"`
	OwnerType    string            `json:"owner_type"`
	OwnerID      string            `json:"owner_id"`
	Name         string            `json:"name"`
	Scopes       db.JSON[[]string] `json:"scopes"`
	SecretDigest string            `json:"-"`
	ExpiresAt    *time.Time        `json:"expires_at"`
	LastUsedAt   *time.Time        `json:"last_used_at"`
	RevokedAt    *time.Time        `json:"revoked_at"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

// TableName names the credentials table.
func (Credential) TableName() string { return "client_credentials" }

// Owner returns who the credential acts for.
func (c Credential) Owner() Owner { return Owner{Type: c.OwnerType, ID: c.OwnerID} }

// Can reports whether the credential holds every scope.
func (c Credential) Can(scopes ...string) bool {
	for _, scope := range scopes {
		if !slices.Contains(c.Scopes.V, scope) {
			return false
		}
	}

	return true
}

type grace struct {
	ID           int64
	CredentialID string
	SecretDigest string
	ExpiresAt    time.Time
}

func (grace) TableName() string { return "client_credential_grace" }

// Options describe a credential to issue.
type Options struct {
	// Type is one of Config.Types.
	Type      string
	Name      string
	Scopes    []string
	ExpiresAt *time.Time
}

// Issue creates a credential for owner and returns it with its secret. Show
// the secret once: only its digest is kept.
func (c *Clients) Issue(ctx context.Context, owner Owner, options Options) (Credential, string, error) {
	scopes, ok := cleanScopes(options.Scopes)
	name := strings.TrimSpace(options.Name)
	_, known := c.cfg.Types[options.Type]
	if !known || !validOwner(owner) || !ok || name == "" || len(name) > 255 ||
		(options.ExpiresAt != nil && !options.ExpiresAt.After(date.Now(ctx))) {
		return Credential{}, "", ErrInput
	}
	secret := rand.Text()
	cred := Credential{
		Type:         options.Type,
		OwnerType:    owner.Type,
		OwnerID:      owner.ID,
		Name:         name,
		Scopes:       db.NewJSON(scopes),
		SecretDigest: digest(secret),
		ExpiresAt:    options.ExpiresAt,
	}
	if err := model.Create(ctx, &cred); err != nil {
		return Credential{}, "", err
	}

	return cred, c.format(cred, secret), nil
}

// List returns owner's credentials of the given types, or of every type when
// none are given, newest first, including revoked and expired ones.
func (c *Clients) List(ctx context.Context, owner Owner, types ...string) ([]Credential, error) {
	if !validOwner(owner) {
		return nil, ErrInput
	}
	query := owned(owner)
	if len(types) > 0 {
		query = query.WhereIn("type", types)
	}

	return query.OrderByDesc("created_at").OrderByDesc("id").Get(ctx)
}

// Find returns owner's credential id, active or not.
func (c *Clients) Find(ctx context.Context, owner Owner, id string) (Credential, error) {
	if !validOwner(owner) {
		return Credential{}, ErrInput
	}
	cred, err := owned(owner).Where("id", "=", strings.ToUpper(id)).First(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return Credential{}, ErrNotFound
	}

	return cred, err
}

// Rotate replaces the secret of owner's credential id and returns the new
// one. The replaced secret keeps working for overlap, at most
// Config.MaxOverlap, so callers can roll the new value out first. Secrets
// from earlier rotations keep their own deadlines; a zero overlap ends all
// of them at once.
func (c *Clients) Rotate(ctx context.Context, owner Owner, id string, overlap time.Duration) (string, error) {
	if !validOwner(owner) || overlap < 0 || overlap > c.cfg.MaxOverlap {
		return "", ErrInput
	}
	secret := rand.Text()
	var rotated Credential
	err := db.Transaction(ctx, func(ctx context.Context) error {
		cred, err := active(ctx, owned(owner).Where("id", "=", strings.ToUpper(id)).LockForUpdate())
		if err != nil {
			return err
		}
		now := date.Now(ctx)
		stale := model.Query[grace]().Where("credential_id", "=", cred.ID)
		if overlap > 0 {
			stale = stale.Where("expires_at", "<=", now)
		}
		if _, err := stale.Delete(ctx); err != nil {
			return err
		}
		if overlap > 0 {
			kept := grace{CredentialID: cred.ID, SecretDigest: cred.SecretDigest, ExpiresAt: now.Add(overlap)}
			if err := model.Create(ctx, &kept); err != nil {
				return err
			}
		}
		rotated = cred

		return model.Update(ctx, &cred, db.Values{"secret_digest": digest(secret)})
	})
	if err != nil {
		return "", err
	}

	return c.format(rotated, secret), nil
}

// Revoke stops owner's credential id from working, including secrets still
// in a rotation overlap.
func (c *Clients) Revoke(ctx context.Context, owner Owner, id string) error {
	if !validOwner(owner) {
		return ErrInput
	}

	return db.Transaction(ctx, func(ctx context.Context) error {
		cred, err := active(ctx, owned(owner).Where("id", "=", strings.ToUpper(id)).LockForUpdate())
		if err != nil {
			return err
		}
		if _, err := model.Query[grace]().Where("credential_id", "=", cred.ID).Delete(ctx); err != nil {
			return err
		}

		return model.Update(ctx, &cred, db.Values{"revoked_at": date.Now(ctx)})
	})
}

// Authenticate returns the active credential that secret belongs to, or
// ErrInvalid.
func (c *Clients) Authenticate(ctx context.Context, secret string) (Credential, error) {
	typ, id, raw, ok := c.parse(secret)
	if !ok {
		return Credential{}, ErrInvalid
	}
	cred, err := active(ctx, model.Query[Credential]().Where("id", "=", id).Where("type", "=", typ))
	if errors.Is(err, ErrNotFound) {
		return Credential{}, ErrInvalid
	}
	if err != nil {
		return Credential{}, err
	}
	now := date.Now(ctx)
	sent := digest(raw)
	if !equal(sent, cred.SecretDigest) {
		kept, err := model.Query[grace]().
			Where("credential_id", "=", cred.ID).
			Where("expires_at", ">", now).
			Get(ctx)
		if err != nil {
			return Credential{}, err
		}
		if !slices.ContainsFunc(kept, func(g grace) bool { return equal(sent, g.SecretDigest) }) {
			return Credential{}, ErrInvalid
		}
	}
	if c.cfg.Active != nil {
		if err := c.cfg.Active(ctx, cred); err != nil {
			return Credential{}, err
		}
	}
	if cred.LastUsedAt == nil || now.Sub(*cred.LastUsedAt) >= c.cfg.TouchInterval {
		if _, err := model.Query[Credential]().Where("id", "=", cred.ID).Update(ctx, db.Values{"last_used_at": now}); err != nil {
			return Credential{}, err
		}
		cred.LastUsedAt = &now
	}

	return cred, nil
}

func owned(owner Owner) *model.Builder[Credential] {
	return model.Query[Credential]().Where("owner_type", "=", owner.Type).Where("owner_id", "=", owner.ID)
}

func active(ctx context.Context, query *model.Builder[Credential]) (Credential, error) {
	cred, err := query.WhereNull("revoked_at").First(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return Credential{}, ErrNotFound
	}
	if err != nil {
		return Credential{}, err
	}
	if cred.ExpiresAt != nil && !date.Now(ctx).Before(*cred.ExpiresAt) {
		return Credential{}, ErrNotFound
	}

	return cred, nil
}

// A secret reads <prefix>_<id>_<secret>: the prefix names the type, the id
// is the credential's ULID and the secret is 26 base32 characters, both in
// lower case. None of the three parts contains an underscore.
func (c *Clients) format(cred Credential, secret string) string {
	return c.cfg.Types[cred.Type] + "_" + strings.ToLower(cred.ID) + "_" + strings.ToLower(secret)
}

func (c *Clients) parse(value string) (typ, id, secret string, ok bool) {
	parts := strings.Split(value, "_")
	if len(parts) != 3 || len(parts[1]) != 26 || len(parts[2]) != 26 {
		return "", "", "", false
	}
	typ, ok = c.prefixes[parts[0]]

	return typ, strings.ToUpper(parts[1]), strings.ToUpper(parts[2]), ok
}

func digest(secret string) string {
	sum := sha256.Sum256([]byte(secret))

	return hex.EncodeToString(sum[:])
}

func equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Owner limits match the other whilesmartgo packages and keep composite
// indexes within MySQL's key size in utf8mb4.
const (
	maxOwnerType = 64
	maxOwnerID   = 128
	maxScope     = 255
)

func validOwner(owner Owner) bool {
	return validPart(owner.Type, maxOwnerType) && validPart(owner.ID, maxOwnerID)
}

func validPart(value string, limit int) bool {
	return value != "" && len(value) <= limit && strings.TrimSpace(value) == value
}

func cleanScopes(scopes []string) ([]string, bool) {
	if len(scopes) == 0 {
		return nil, false
	}
	cleaned := slices.Clone(scopes)
	for _, scope := range cleaned {
		if !validPart(scope, maxScope) || strings.ContainsAny(scope, " \t\r\n") {
			return nil, false
		}
	}
	slices.Sort(cleaned)

	return slices.Compact(cleaned), true
}
