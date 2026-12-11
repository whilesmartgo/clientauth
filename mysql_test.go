package clientauth_test

import (
	"database/sql"
	"os"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("WRAPKIT_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Fatal("set WRAPKIT_TEST_MYSQL_DSN to a dedicated MySQL test database")
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil || cfg.DBName == "" {
		t.Fatal("WRAPKIT_TEST_MYSQL_DSN must select a test database")
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal("could not initialize the MySQL connector")
	}
	db := sql.OpenDB(connector)
	t.Cleanup(func() { db.Close() })
	if err := db.PingContext(t.Context()); err != nil {
		t.Fatalf("connect to MySQL: %v", err)
	}
	return db
}
