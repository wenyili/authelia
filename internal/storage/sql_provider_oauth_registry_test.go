// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	reg "github.com/authelia/authelia/v4/internal/oauthregistry"
)

func TestOAuthRegistryConcurrencyAndPersistence(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "oauth.sqlite3")
	p := newTestSQLiteProviderAtPath(t, path)
	require.NoError(t, p.StartupCheck())
	t.Cleanup(func() { _ = p.Close() })
	initial, err := p.OAuthSettings(ctx)
	require.NoError(t, err)
	assert.Empty(t, initial.Resources)
	assert.False(t, initial.Open)
	s := initial
	s.Issuer, s.Open, s.MaxClients, s.PerMinute = "https://issuer.example.test", true, 2, 1
	require.NoError(t, p.SaveOAuthSettings(ctx, s, "admin"))
	require.ErrorIs(t, p.SaveOAuthSettings(ctx, initial, "admin"), reg.ErrConflict)
	s, err = p.OAuthSettings(ctx)
	require.NoError(t, err)
	now := time.Now().Unix()
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := range 6 {
		wg.Go(func() {
			errs <- p.RegisterOAuthClient(ctx, reg.Client{ID: fmt.Sprintf("dcr_%d", i), Created: now}, "digest", s, "test-source")
		})
	}
	wg.Wait()
	close(errs)
	var registered int
	for err = range errs {
		if err == nil {
			registered++
			continue
		}
		require.ErrorIs(t, err, reg.ErrQuota)
	}
	require.Equal(t, 1, registered)
	require.NoError(t, p.RegisterOAuthClient(ctx, reg.Client{ID: "dcr_second", Created: now}, "digest", s, "another-source"))
	assert.ErrorIs(t, p.RegisterOAuthClient(ctx, reg.Client{ID: "dcr_third", Created: now + 120}, "digest", s, "another-source"), reg.ErrQuota)
	reader := newTestSQLiteProviderAtPath(t, path)
	require.NoError(t, reader.StartupCheck())
	t.Cleanup(func() { _ = reader.Close() })
	client, digest, err := reader.OAuthClient(ctx, "dcr_second")
	require.NoError(t, err)
	assert.Equal(t, "dcr_second", client.ID)
	assert.Equal(t, "digest", digest)
	require.NoError(t, p.DisableOAuthClient(ctx, client.ID, "admin"))
	_, _, err = reader.OAuthClient(ctx, client.ID)
	assert.ErrorIs(t, err, sql.ErrNoRows)
	list, err := reader.OAuthClients(ctx)
	require.NoError(t, err)
	assert.Len(t, list, 2)
}
