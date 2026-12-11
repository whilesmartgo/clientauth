package clientauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

//go:embed migration.sql
var migration string

type Store struct{ DB *sql.DB }

func (s Store) Migrate(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, migration)
	return err
}

type Owner struct{ Organization, Project, Environment string }
type Client struct {
	ID     string
	Owner  Owner
	Scopes []string
}

var ErrInactive = errors.New("client credential is unknown or revoked")

func digest(secret string) string {
	hash := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(hash[:])
}

func (s Store) Issue(ctx context.Context, owner Owner, scopes []string) (id, secret string, err error) {
	if strings.TrimSpace(owner.Organization) == "" || strings.TrimSpace(owner.Project) == "" || strings.TrimSpace(owner.Environment) == "" || len(scopes) == 0 {
		return "", "", errors.New("organization, project, environment and scopes are required")
	}
	for _, scope := range scopes {
		if strings.TrimSpace(scope) == "" || strings.TrimSpace(scope) != scope {
			return "", "", errors.New("invalid credential scope")
		}
	}
	scopes = slices.Clone(scopes)
	slices.Sort(scopes)
	encoded, err := json.Marshal(slices.Compact(scopes))
	if err != nil {
		return "", "", err
	}
	id, secret = rand.Text(), "sk_"+rand.Text()
	_, err = s.DB.ExecContext(ctx, "INSERT INTO client_credentials (id, organization_id, project_id, environment_id, scopes, secret_digest) VALUES (?,?,?,?,?,?)", id, owner.Organization, owner.Project, owner.Environment, string(encoded), digest(secret))
	if err != nil {
		return "", "", err
	}
	return id, secret, nil
}

func (s Store) lookup(ctx context.Context, secret string) (Client, error) {
	var c Client
	var encoded string
	err := s.DB.QueryRowContext(ctx, "SELECT id, organization_id, project_id, environment_id, scopes FROM client_credentials WHERE secret_digest=? AND revoked=FALSE", digest(secret)).Scan(&c.ID, &c.Owner.Organization, &c.Owner.Project, &c.Owner.Environment, &encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrInactive
	}
	if err != nil {
		return Client{}, err
	}
	err = json.Unmarshal([]byte(encoded), &c.Scopes)
	return c, err
}

func (s Store) Rotate(ctx context.Context, owner Owner, id string) (string, error) {
	secret := "sk_" + rand.Text()
	err := changed(s.DB.ExecContext(ctx, `UPDATE client_credentials SET secret_digest=?
        WHERE id=? AND organization_id=? AND project_id=? AND environment_id=? AND revoked=FALSE`,
		digest(secret), id, owner.Organization, owner.Project, owner.Environment))
	if err != nil {
		return "", err
	}
	return secret, nil
}

func (s Store) Revoke(ctx context.Context, owner Owner, id string) error {
	return changed(s.DB.ExecContext(ctx, `UPDATE client_credentials SET revoked=TRUE
        WHERE id=? AND organization_id=? AND project_id=? AND environment_id=? AND revoked=FALSE`,
		id, owner.Organization, owner.Project, owner.Environment))
}

func changed(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return ErrInactive
	}
	return err
}
