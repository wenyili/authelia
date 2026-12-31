// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	reg "github.com/authelia/authelia/v4/internal/oauthregistry"
)

func (p *SQLProvider) OAuthSettings(ctx context.Context) (s reg.Settings, err error) {
	var raw []byte
	var revision int64
	if err = p.conn(ctx).QueryRowxContext(ctx, "SELECT revision, body FROM oauth_resource_settings WHERE id=1").Scan(&revision, &raw); err != nil {
		return
	}
	err = json.Unmarshal(raw, &s)
	s.Revision = revision
	return
}

func (p *SQLProvider) SaveOAuthSettings(ctx context.Context, s reg.Settings, actor string) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tx, err := p.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, p.db.Rebind("UPDATE oauth_resource_settings SET revision=revision+1,body=? WHERE id=1 AND revision=?"), string(raw), s.Revision)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return reg.ErrConflict
	}
	if _, err = tx.ExecContext(ctx, p.db.Rebind("INSERT INTO oauth_resource_events (occurred,actor,action,subject) VALUES (?,?,?,?)"), time.Now().Unix(), actor, "settings.update", s.Issuer); err != nil {
		return err
	}
	return tx.Commit()
}

func (p *SQLProvider) RegisterOAuthClient(ctx context.Context, c reg.Client, digest string, s reg.Settings, source string) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tx, err := p.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, p.db.Rebind("UPDATE oauth_resource_settings SET registrations=registrations+1 WHERE id=1 AND revision=? AND registrations<?"), s.Revision, s.MaxClients)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return reg.ErrQuota
	}
	var recent int
	if err = tx.GetContext(ctx, &recent, p.db.Rebind("SELECT COUNT(*) FROM oauth_registered_clients WHERE source=? AND created>?"), source, c.Created-60); err != nil {
		return err
	}
	if recent >= s.PerMinute {
		return reg.ErrQuota
	}
	if _, err = tx.ExecContext(ctx, p.db.Rebind("INSERT INTO oauth_registered_clients (client_id,body,secret_digest,source,created) VALUES (?,?,?,?,?)"), c.ID, string(raw), digest, source, c.Created); err != nil {
		return err
	}
	return tx.Commit()
}

func (p *SQLProvider) OAuthClient(ctx context.Context, id string) (c reg.Client, digest string, err error) {
	var raw []byte
	err = p.conn(ctx).QueryRowxContext(ctx, p.db.Rebind("SELECT body,secret_digest FROM oauth_registered_clients WHERE client_id=? AND disabled=0"), id).Scan(&raw, &digest)
	if err == nil {
		err = json.Unmarshal(raw, &c)
	}
	return
}
func (p *SQLProvider) OAuthClients(ctx context.Context) ([]reg.Client, error) {
	rows, err := p.conn(ctx).QueryxContext(ctx, "SELECT body,disabled FROM oauth_registered_clients ORDER BY created DESC,client_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	clients := []reg.Client{}
	for rows.Next() {
		var c reg.Client
		var raw []byte
		var disabled int
		if err = rows.Scan(&raw, &disabled); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		c.Disabled = disabled != 0
		clients = append(clients, c)
	}
	return clients, rows.Err()
}
func (p *SQLProvider) DisableOAuthClient(ctx context.Context, id, actor string) error {
	tx, err := p.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, p.db.Rebind("UPDATE oauth_registered_clients SET disabled=1 WHERE client_id=? AND disabled=0"), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	if _, err = tx.ExecContext(ctx, p.db.Rebind("INSERT INTO oauth_resource_events (occurred,actor,action,subject) VALUES (?,?,?,?)"), time.Now().Unix(), actor, "client.disable", id); err != nil {
		return err
	}
	return tx.Commit()
}
