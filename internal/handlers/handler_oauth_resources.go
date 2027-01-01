// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"github.com/authelia/authelia/v4/internal/oidc"
	"mime"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/authelia/authelia/v4/internal/middlewares"
	reg "github.com/authelia/authelia/v4/internal/oauthregistry"
)

func registrySettings(ctx *middlewares.AutheliaCtx) (reg.Repository, reg.Settings, bool) {
	repo, ok := ctx.Providers.StorageProvider.(reg.Repository)
	if !ok {
		ctx.ReplyStatusCode(503)
		return nil, reg.Settings{}, false
	}
	s, err := repo.OAuthSettings(ctx)
	if err != nil {
		ctx.Logger.WithError(err).Error("Loading OAuth resource settings")
		ctx.ReplyStatusCode(503)
		return nil, s, false
	}
	issuer, err := ctx.IssuerURL()
	if err != nil || (s.Issuer != "" && s.Issuer != issuer.String()) {
		ctx.ReplyForbidden()
		return nil, s, false
	}
	s.Issuer = issuer.String()
	return repo, s, true
}

func OAuthResourcesGET(ctx *middlewares.AutheliaCtx) {
	repo, s, ok := registrySettings(ctx)
	if !ok {
		return
	}
	clients, err := repo.OAuthClients(ctx)
	if err != nil {
		ctx.ReplyStatusCode(503)
		return
	}
	var static []string
	for _, c := range ctx.Configuration.IdentityProviders.OIDC.Clients {
		static = append(static, c.ID)
	}
	_ = ctx.SetJSONBody(map[string]any{"settings": s, "clients": clients, "static_clients": static})
}
func OAuthResourcesPUT(ctx *middlewares.AutheliaCtx) {
	repo, prev, ok := registrySettings(ctx)
	if !ok {
		return
	}
	user, err := ctx.GetSession()
	if err != nil {
		ctx.ReplyForbidden()
		return
	}
	var next reg.Settings
	if len(ctx.PostBody()) > 1024*1024 || json.Unmarshal(ctx.PostBody(), &next, json.RejectUnknownMembers(true)) != nil {
		ctx.ReplyStatusCode(400)
		return
	}
	next.Issuer = prev.Issuer
	if next.Revision != prev.Revision {
		ctx.ReplyStatusCode(412)
		return
	}
	if err = next.Validate(prev); err != nil {
		_ = ctx.ReplyJSON(map[string]string{"status": "KO", "message": err.Error()}, 400)
		return
	}
	next.VersionResources(prev)
	if err = repo.SaveOAuthSettings(ctx, next, user.Username); err != nil {
		if errors.Is(err, reg.ErrConflict) {
			ctx.ReplyStatusCode(412)
		} else {
			ctx.ReplyStatusCode(503)
		}
		return
	}
	ctx.ReplyOK()
}
func OAuthClientDisablePOST(ctx *middlewares.AutheliaCtx) {
	repo, _, ok := registrySettings(ctx)
	if !ok {
		return
	}
	user, err := ctx.GetSession()
	if err != nil {
		ctx.ReplyForbidden()
		return
	}
	id, _ := ctx.UserValue("id").(string)
	if err = repo.DisableOAuthClient(ctx, id, user.Username); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			ctx.ReplyStatusCode(404)
		} else {
			ctx.ReplyStatusCode(503)
		}
		return
	}
	ctx.ReplyOK()
}

var registrationHashSlots = make(chan struct{}, 4)

type registrationRequest struct {
	Name      string   `json:"client_name"`
	Redirects []string `json:"redirect_uris"`
	Method    string   `json:"token_endpoint_auth_method"`
	Grants    []string `json:"grant_types"`
	Responses []string `json:"response_types"`
	Scope     string   `json:"scope"`
}

func registrationError(ctx *middlewares.AutheliaCtx, status int, code, description string) {
	_ = ctx.ReplyJSON(map[string]string{"error": code, "error_description": description}, status)
}

func OAuthClientRegistrationPOST(ctx *middlewares.AutheliaCtx) {
	repo, s, ok := registrySettings(ctx)
	if !ok {
		return
	}
	if !s.Open {
		ctx.ReplyStatusCode(404)
		return
	}
	mt, _, _ := mime.ParseMediaType(string(ctx.Request.Header.ContentType()))
	if mt != "application/json" || len(ctx.PostBody()) > 16384 {
		registrationError(ctx, 400, "invalid_client_metadata", "Expected a JSON object of at most 16 KiB.")
		return
	}
	var metadata map[string]jsontext.Value
	var r registrationRequest
	if json.Unmarshal(ctx.PostBody(), &metadata) != nil || metadata == nil || json.Unmarshal(ctx.PostBody(), &r) != nil {
		registrationError(ctx, 400, "invalid_client_metadata", "Invalid registration document.")
		return
	}
	for _, key := range []string{"sector_identifier_uri", "client_id", "client_secret", "authorization_policy", "jwks_uri", "jwks", "software_statement"} {
		if _, exists := metadata[key]; exists {
			registrationError(ctx, 400, "invalid_client_metadata", "Unsupported registration field: "+key)
			return
		}
	}
	if len(r.Redirects) == 0 || len(r.Redirects) > 12 {
		registrationError(ctx, 400, "invalid_redirect_uri", "Supply between one and twelve callback URLs.")
		return
	}
	for _, u := range r.Redirects {
		if !reg.ValidRedirect(u) {
			registrationError(ctx, 400, "invalid_redirect_uri", "Supply an absolute HTTPS callback or an HTTP loopback callback without user information, wildcards, or fragments.")
			return
		}
	}
	if r.Method == "" {
		r.Method = "client_secret_basic"
	}
	if r.Grants == nil {
		r.Grants = []string{"authorization_code"}
	}
	if r.Responses == nil {
		r.Responses = []string{"code"}
	}
	if !slices.Contains(s.AuthMethods, r.Method) || !slices.Equal(r.Responses, []string{"code"}) || !slices.Contains(r.Grants, "authorization_code") || (len(r.Grants) != 1 && !(len(r.Grants) == 2 && slices.Contains(r.Grants, "refresh_token"))) || len(r.Name) > 128 || strings.IndexFunc(r.Name, unicode.IsControl) >= 0 {
		registrationError(ctx, 400, "invalid_client_metadata", "Unsupported client metadata.")
		return
	}
	for _, g := range r.Grants {
		if g != "authorization_code" && g != "refresh_token" {
			registrationError(ctx, 400, "invalid_client_metadata", "Unsupported grant type.")
			return
		}
	}
	for _, v := range strings.Fields(r.Scope) {
		known := v == "offline_access" && slices.Contains(r.Grants, "refresh_token")
		for _, res := range s.Resources {
			for _, sc := range res.Scopes {
				if res.Enabled && v == sc.Name {
					known = true
				}
			}
		}
		if !known {
			registrationError(ctx, 400, "invalid_client_metadata", "Unknown requested scope.")
			return
		}
	}
	id := reg.ClientPrefix + uuid.NewString()
	if r.Name == "" {
		r.Name = id
	}
	c := reg.Client{ID: id, Created: ctx.GetClock().Now().Unix(), Name: r.Name, Redirects: r.Redirects, Method: r.Method, Grants: r.Grants, Scope: r.Scope}
	var secret, digest string
	if r.Method != "none" {
		// Bound CPU work on this anonymous endpoint across source addresses.
		select {
		case registrationHashSlots <- struct{}{}:
			defer func() { <-registrationHashSlots }()
		default:
			ctx.Response.Header.Set("Retry-After", "1")
			registrationError(ctx, 429, "temporarily_unavailable", "Registration is busy.")
			return
		}
		var raw [32]byte
		rand.Read(raw[:])
		secret = base64.RawURLEncoding.EncodeToString(raw[:])
		hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
		if err != nil {
			ctx.ReplyStatusCode(500)
			return
		}
		digest = string(hash)
	}
	if err := repo.RegisterOAuthClient(ctx, c, digest, s, ctx.RemoteIP().String()); err != nil {
		if errors.Is(err, reg.ErrQuota) {
			ctx.Response.Header.Set("Retry-After", "60")
			registrationError(ctx, 429, "temporarily_unavailable", "Registration limit reached.")
		} else {
			ctx.Logger.WithError(err).Error("Persisting OAuth registration")
			ctx.ReplyStatusCode(503)
		}
		return
	}
	response := struct {
		reg.Client
		ResponseTypes []string `json:"response_types"`
		Secret        string   `json:"client_secret,omitempty"`
		Expires       *int     `json:"client_secret_expires_at,omitempty"`
	}{Client: c, ResponseTypes: r.Responses, Secret: secret}
	if secret != "" {
		response.Expires = new(int)
	}
	ctx.Response.Header.Set("Cache-Control", "no-store")
	_ = ctx.ReplyJSON(response, http.StatusCreated)
}

func applyManagedDiscovery(ctx *middlewares.AutheliaCtx, metadata *oidc.OAuth2WellKnownConfiguration) bool {
	if !ctx.Configuration.Administration.OAuthResourcesEnabled() {
		return true
	}
	_, s, ok := registrySettings(ctx)
	if !ok {
		return false
	}
	if s.Open {
		metadata.RegistrationEndpoint = strings.TrimRight(metadata.Issuer, "/") + oidc.ManagedRegistrationPath
	}
	scopes := slices.Clone(metadata.ScopesSupported)
	for _, r := range s.Resources {
		if r.Enabled {
			for _, scope := range r.Scopes {
				if !slices.Contains(scopes, scope.Name) {
					scopes = append(scopes, scope.Name)
				}
			}
		}
	}
	metadata.ScopesSupported = scopes
	return true
}
