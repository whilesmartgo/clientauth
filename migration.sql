CREATE TABLE IF NOT EXISTS client_credentials (
    id VARBINARY(255) PRIMARY KEY,
    organization_id VARBINARY(255) NOT NULL,
    project_id VARBINARY(255) NOT NULL,
    environment_id VARBINARY(255) NOT NULL,
    scopes TEXT NOT NULL,
    secret_digest VARBINARY(64) NOT NULL UNIQUE,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
) ENGINE=InnoDB;
