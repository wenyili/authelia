// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidc

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	oauth "authelia.com/provider/oauth2"
	"github.com/go-crypt/crypt/algorithm/bcrypt"

	"github.com/authelia/authelia/v4/internal/authorization"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	reg "github.com/authelia/authelia/v4/internal/oauthregistry"
	"github.com/authelia/authelia/v4/internal/storage"
)

const ManagedRegistrationPath = "/api/oidc/register"

type managedClients struct {
	repo      reg.Repository
	config    *schema.IdentityProvidersOpenIDConnect
	keyID     string
	algorithm string
}

func (p *OpenIDConnectProvider) enableManagedClients(storage storage.Provider, c *schema.IdentityProvidersOpenIDConnect) error {
	repo, ok := storage.(reg.Repository)
	if !ok {
		return errors.New("OAuth resource management requires a registry storage provider")
	}
	m := &managedClients{repo: repo, config: c}
	for _, key := range c.JSONWebKeys {
		if key.Use == KeyUseSignature && key.KeyID != "" && key.Algorithm != "" {
			m.keyID, m.algorithm = key.KeyID, key.Algorithm
			break
		}
	}
	if m.keyID == "" {
		return errors.New("OAuth resource management requires an issuer signing key")
	}
	p.Store.managed = m
	p.Config.managed = m
	return nil
}

func (s *Store) IsManagedClient(id string) bool {
	return s.managed != nil && strings.HasPrefix(id, reg.ClientPrefix)
}

func (s *Store) GetRegisteredClient(ctx context.Context, id string) (Client, error) {
	return s.lookupClient(ctx, id, nil, nil)
}

// ClientForResource builds a private policy view for this request. A lookup without a resource is
// used by the protocol library for preliminary metadata validation; its default policy denies all users.
func (s *Store) ClientForResource(ctx context.Context, id string, resources, scopes []string) (Client, error) {
	if s.IsManagedClient(id) && len(resources) != 1 {
		return nil, oauth.ErrInvalidTarget
	}
	return s.lookupClient(ctx, id, resources, scopes)
}
func (s *Store) lookupClient(ctx context.Context, id string, resources, scopes []string) (Client, error) {
	if !s.IsManagedClient(id) {
		return s.ClientStore.GetRegisteredClient(ctx, id)
	}
	m := s.managed
	settings, err := m.repo.OAuthSettings(ctx)
	if err != nil {
		return nil, err
	}
	if settings.Issuer == "" || settings.Issuer != s.config.GetIssuer(ctx) {
		return nil, oauth.ErrInvalidClient
	}
	row, digest, err := m.repo.OAuthClient(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, oauth.ErrInvalidClient
	}
	if err != nil {
		return nil, err
	}
	if row.ID != id {
		return nil, oauth.ErrInvalidClient
	}
	var secret *schema.PasswordDigest
	if digest != "" {
		decoded, err := bcrypt.Decode(digest)
		if err != nil {
			return nil, err
		}
		secret = schema.NewPasswordDigest(decoded)
	}
	cfg := schema.IdentityProvidersOpenIDConnectClient{
		ID: id, Name: row.Name, Secret: secret,
		Public: row.Method == "none", ApplicationType: "web",
		RedirectURIs: row.Redirects, TokenEndpointAuthMethod: row.Method,
		GrantTypes: row.Grants, ResponseTypes: []string{"code"}, ResponseModes: []string{"query"},
		RequirePKCE: true, PKCEChallengeMethod: "S256", ConsentMode: "explicit",
		ResourceStrategy: "exact", RequestedResourceMode: "explicit", RequestedAudienceMode: "explicit",
		AuthorizationPolicy: "managed",
	}
	for _, u := range row.Redirects {
		if strings.HasPrefix(u, "http://") {
			cfg.ApplicationType = "native"
		}
	}
	cfg.AccessTokenSignedResponseAlg = m.algorithm
	cfg.AccessTokenSignedResponseKeyID = m.keyID
	cfg.IDTokenSignedResponseAlg = m.algorithm
	cfg.IDTokenSignedResponseKeyID = m.keyID
	policy := ClientAuthorizationPolicy{Name: "managed", DefaultPolicy: authorization.Denied}
	allowed := map[string]bool{}
	for _, name := range strings.Fields(row.Scope) {
		allowed[name] = true
	}
	added := map[string]bool{}
	var selected *reg.Resource
	for i, r := range settings.Resources {
		if !r.Enabled || (resources != nil && (len(resources) != 1 || resources[0] != r.URI)) {
			continue
		}
		cfg.Resource = append(cfg.Resource, r.URI)
		for _, scope := range r.Scopes {
			if (row.Scope == "" || allowed[scope.Name]) && !added[scope.Name] {
				added[scope.Name] = true
				cfg.Scopes = append(cfg.Scopes, scope.Name)
			}
		}
		if resources != nil {
			selected = &settings.Resources[i]
			policy = ManagedResourcePolicy(r)
		}
	}
	if slices.Contains(row.Grants, "refresh_token") && (row.Scope == "" || allowed[ScopeOfflineAccess]) {
		cfg.Scopes = append(cfg.Scopes, ScopeOfflineAccess)
	}
	if resources != nil && selected == nil {
		return nil, oauth.ErrInvalidTarget
	}
	for _, scope := range scopes {
		if !slices.Contains(cfg.Scopes, scope) {
			return nil, oauth.ErrInvalidScope
		}
	}
	client := NewClient(cfg, m.config, map[string]ClientAuthorizationPolicy{"managed": policy}).(*RegisteredClient)
	client.Lifespans.AccessToken = 5 * time.Minute
	client.managedResource = selected
	return client, nil
}

func ResourceVersion(client Client) int64 {
	if c, ok := client.(*RegisteredClient); ok && c.managedResource != nil {
		return c.managedResource.Version
	}
	return 0
}

func ManagedResourcePolicy(r reg.Resource) ClientAuthorizationPolicy {
	p := schema.IdentityProvidersOpenIDConnectPolicy{DefaultPolicy: "deny"}
	if r.Enabled {
		p.Rules = []schema.IdentityProvidersOpenIDConnectPolicyRule{{Policy: r.Level, Subjects: schema.AccessControlRuleSubjects{{"group:" + r.Group}}}}
	}
	return NewClientAuthorizationPolicy(r.URI, p)
}

type managedTokenContextKey struct{}

func ManagedTokenContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, managedTokenContextKey{}, true)
}
