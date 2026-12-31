ALTER TABLE oauth2_consent_session ADD COLUMN resource_version BIGINT NOT NULL DEFAULT 0;
CREATE TABLE oauth_resource_settings (
    id INTEGER PRIMARY KEY,
    revision BIGINT NOT NULL,
    registrations BIGINT NOT NULL,
    body MEDIUMTEXT NOT NULL
);
INSERT INTO oauth_resource_settings (id, revision, registrations, body) VALUES (1, 0, 0, '{"auth_methods":["none","client_secret_basic","client_secret_post"],"max_clients":1000,"per_minute":10,"resources":[],"https_callbacks":[]}');
CREATE TABLE oauth_registered_clients (
    client_id VARCHAR(64) PRIMARY KEY,
    body TEXT NOT NULL,
    secret_digest VARCHAR(255) NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    source VARCHAR(64) NOT NULL,
    created BIGINT NOT NULL
);
CREATE INDEX oauth_registered_source_time ON oauth_registered_clients (source, created);
CREATE TABLE oauth_resource_events (
    occurred BIGINT NOT NULL,
    actor VARCHAR(255) NOT NULL,
    action VARCHAR(64) NOT NULL,
    subject VARCHAR(255) NOT NULL
);
