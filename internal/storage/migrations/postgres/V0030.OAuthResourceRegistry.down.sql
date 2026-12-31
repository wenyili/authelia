DROP TABLE oauth_resource_events;
DROP TABLE oauth_registered_clients;
DROP TABLE oauth_resource_settings;
ALTER TABLE oauth2_consent_session DROP COLUMN resource_version;
