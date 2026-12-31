// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidc

import (
	"context"
	"testing"

	oauth "authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/authorization"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	reg "github.com/authelia/authelia/v4/internal/oauthregistry"
)

type managedClientTestRepository struct {
	reg.Repository
	settings reg.Settings
	client   reg.Client
}

func (r managedClientTestRepository) OAuthSettings(context.Context) (reg.Settings, error) {
	return r.settings, nil
}

func (r managedClientTestRepository) OAuthClient(context.Context, string) (reg.Client, string, error) {
	return r.client, "", nil
}

func TestManagedClientResourceIsolation(t *testing.T) {
	const issuer = "https://issuer.example.test"
	a := reg.Resource{URI: "https://a.example.test", Enabled: true, Level: "one_factor", Group: "editors", Version: 1, Scopes: []reg.Scope{{Name: "read.a"}}}
	b := reg.Resource{URI: "https://b.example.test", Enabled: true, Level: "two_factor", Group: "viewers", Version: 3, Scopes: []reg.Scope{{Name: "read.b"}}}
	repo := managedClientTestRepository{settings: reg.Settings{Issuer: issuer, Resources: []reg.Resource{a, b}},
		client: reg.Client{ID: "dcr_test", Method: "none", Grants: []string{"authorization_code"}}}
	store := Store{managed: &managedClients{repo: repo, config: &schema.IdentityProvidersOpenIDConnect{}, keyID: "sign", algorithm: "RS256"}, config: &Config{Issuers: IssuersConfig{AccessToken: issuer}}}
	ctx := t.Context()
	id := repo.client.ID
	member := authorization.Subject{Username: "one", Groups: []string{"editors"}}
	client, err := store.GetRegisteredClient(ctx, id)
	require.NoError(t, err)
	policy := client.GetAuthorizationPolicy()
	require.Equal(t, authorization.Denied, policy.GetRequiredLevel(member))
	one, err := store.ClientForResource(ctx, id, []string{a.URI}, []string{"read.a"})
	require.NoError(t, err)
	two, err := store.ClientForResource(ctx, id, []string{b.URI}, []string{"read.b"})
	require.NoError(t, err)
	p1, p2 := one.GetAuthorizationPolicy(), two.GetAuthorizationPolicy()
	assert.Equal(t, authorization.OneFactor, p1.GetRequiredLevel(member))
	assert.Equal(t, authorization.Denied, p2.GetRequiredLevel(member))
	assert.Equal(t, int64(1), ResourceVersion(one))
	assert.Equal(t, int64(3), ResourceVersion(two))
	assert.Empty(t, one.GetSectorIdentifierURI())
	assert.Equal(t, "S256", one.GetPKCEChallengeMethod())
	assert.Equal(t, ClientConsentModeExplicit, one.GetConsentPolicy().Mode)
	for _, target := range [][]string{nil, {a.URI, b.URI}, {"https://unknown.example.test"}} {
		_, err = store.ClientForResource(ctx, id, target, nil)
		assert.ErrorIs(t, err, oauth.ErrInvalidTarget)
	}
	_, err = store.ClientForResource(ctx, id, []string{a.URI}, []string{"read.b"})
	assert.ErrorIs(t, err, oauth.ErrInvalidScope)
	_, err = store.ClientForResource(ctx, id, []string{a.URI}, []string{"offline_access"})
	assert.ErrorIs(t, err, oauth.ErrInvalidScope)
}
