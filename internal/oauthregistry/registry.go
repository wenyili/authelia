// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package oauthregistry defines the administrator-managed OAuth resources and registration policy.
package oauthregistry

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const ClientPrefix = "dcr_"

var (
	ErrConflict = errors.New("OAuth configuration has changed; reload before saving")
	ErrQuota    = errors.New("OAuth registration quota exceeded")
)

type Scope struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}
type Resource struct {
	Version int64   `json:"version"`
	URI     string  `json:"uri"`
	Name    string  `json:"name"`
	Enabled bool    `json:"enabled"`
	Group   string  `json:"group"`
	Level   string  `json:"level"`
	Scopes  []Scope `json:"scopes"`
	WebURL  string  `json:"web_url"`
}
type Settings struct {
	Revision int64  `json:"revision"`
	Issuer   string `json:"issuer"`
	Open     bool   `json:"open"`
	// Deprecated: accepted for compatibility with earlier registry settings.
	Loopback bool `json:"loopback"`
	// Deprecated: callbacks are registered per client.
	HTTPSCallbacks []string   `json:"https_callbacks"`
	AuthMethods    []string   `json:"auth_methods"`
	MaxClients     int        `json:"max_clients"`
	PerMinute      int        `json:"per_minute"`
	Resources      []Resource `json:"resources"`
}
type Client struct {
	ID        string   `json:"client_id"`
	Name      string   `json:"client_name"`
	Redirects []string `json:"redirect_uris"`
	Method    string   `json:"token_endpoint_auth_method"`
	Grants    []string `json:"grant_types"`
	Scope     string   `json:"scope,omitempty"`
	Created   int64    `json:"client_id_issued_at"`
	Disabled  bool     `json:"disabled,omitzero"`
}
type Repository interface {
	OAuthSettings(context.Context) (Settings, error)
	SaveOAuthSettings(context.Context, Settings, string) error
	RegisterOAuthClient(context.Context, Client, string, Settings, string) error
	OAuthClient(context.Context, string) (Client, string, error)
	OAuthClients(context.Context) ([]Client, error)
	DisableOAuthClient(context.Context, string, string) error
}

func validText(s string, max int) bool {
	return s != "" && len(s) <= max && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func httpsURI(raw string, web bool) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || !validText(raw, 2048) || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "#*\\") {
		return nil, false
	}
	if web && (u.RawQuery != "" || u.ForceQuery || u.RawPath != "" || (u.Path != "" && u.Path != "/" && path.Clean(u.Path) != u.Path)) {
		return nil, false
	}
	return u, true
}

func (s Settings) Validate(previous Settings) error {
	if s.MaxClients < 1 || s.MaxClients > 100000 || s.PerMinute < 1 || s.PerMinute > 1000 {
		return errors.New("registration limits are out of range")
	}
	if len(s.Resources) > 128 {
		return errors.New("too many resources")
	}
	if len(s.AuthMethods) == 0 && s.Open {
		return errors.New("select a token endpoint authentication method before enabling registration")
	}
	methods := map[string]bool{}
	for _, method := range s.AuthMethods {
		if methods[method] || !slices.Contains([]string{"none", "client_secret_basic", "client_secret_post"}, method) {
			return errors.New("invalid or duplicate token endpoint authentication method")
		}
		methods[method] = true
	}
	resources := map[string]bool{}
	var bindings []*url.URL
	for _, r := range s.Resources {
		if _, ok := httpsURI(r.URI, false); !ok || strings.Contains(r.URI, "|") || resources[r.URI] {
			return fmt.Errorf("invalid or duplicate resource URI %q", r.URI)
		}
		resources[r.URI] = true
		if !validText(r.Name, 128) || (r.Enabled && !validText(r.Group, 128)) || (r.Level != "one_factor" && r.Level != "two_factor") {
			return errors.New("resource needs a name, an authentication level and an admission group before activation")
		}
		if len(r.Scopes) > 64 || (r.Enabled && len(r.Scopes) == 0) {
			return errors.New("active resource requires between one and 64 permissions")
		}
		names := map[string]bool{}
		for _, sc := range r.Scopes {
			if !validScope(sc.Name) || names[sc.Name] || !validText(sc.Description, 512) {
				return fmt.Errorf("invalid permission or description %q", sc.Name)
			}
			names[sc.Name] = true
		}
		if r.WebURL != "" {
			u, ok := httpsURI(r.WebURL, true)
			if !ok {
				return fmt.Errorf("invalid web binding %q", r.WebURL)
			}
			for _, b := range bindings {
				if matches(b, u) || matches(u, b) {
					return errors.New("web bindings overlap")
				}
			}
			bindings = append(bindings, u)
		}
	}
	for _, r := range previous.Resources {
		if !resources[r.URI] {
			return errors.New("keep existing resource identifiers; disable a resource to retire it")
		}
	}
	return nil
}

// VersionResources binds consent and issued grants to the policy the administrator saved.
func (s *Settings) VersionResources(previous Settings) {
	old := map[string]Resource{}
	for _, r := range previous.Resources {
		old[r.URI] = r
	}
	for i, r := range s.Resources {
		before, exists := old[r.URI]
		if exists && before.Enabled == r.Enabled && before.Group == r.Group && before.Level == r.Level && before.Name == r.Name && slices.Equal(before.Scopes, r.Scopes) {
			s.Resources[i].Version = before.Version
		} else {
			s.Resources[i].Version = previous.Revision + 1
		}
	}
}

func validScope(name string) bool {
	if len(name) == 0 || len(name) > 128 || strings.HasPrefix(name, "authelia.") || slices.Contains([]string{"openid", "online_access", "bound_key", "offline", "offline_access", "profile", "email", "groups", "address", "phone"}, name) {
		return false
	}
	for _, c := range name {
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' || c == '|' {
			return false
		}
	}
	return true
}

func sameWebHost(binding, target *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() == "443" {
			return ""
		}
		return u.Port()
	}
	return strings.EqualFold(strings.TrimSuffix(binding.Hostname(), "."), strings.TrimSuffix(target.Hostname(), ".")) && port(binding) == port(target)
}

func matches(binding, target *url.URL) bool {
	base := strings.TrimSuffix(binding.Path, "/")
	return sameWebHost(binding, target) && (base == "" || path.Clean(target.Path) == base || strings.HasPrefix(path.Clean(target.Path), base+"/"))
}
func (s Settings) WebResource(target *url.URL) *Resource {
	for i, r := range s.Resources {
		if r.WebURL != "" {
			b, err := url.Parse(r.WebURL)
			if err == nil && matches(b, target) {
				return &s.Resources[i]
			}
		}
	}
	return nil
}

// ValidRedirect accepts HTTPS callbacks and HTTP callbacks on a loopback host.
func ValidRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !validText(raw, 2048) || strings.IndexFunc(raw, unicode.IsSpace) >= 0 || strings.ContainsAny(raw, "#*\\") || u.Hostname() == "" || u.User != nil {
		return false
	}
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") || strings.Contains(host, ":") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Zone() != "" || !strings.HasPrefix(u.Host, "[") {
			return false
		}
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && (strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"))
}

// MatchesRedirect permits a native loopback IP callback to vary only its listening port.
func MatchesRedirect(raw string, registered []string) bool {
	if !ValidRedirect(raw) {
		return false
	}
	if slices.Contains(registered, raw) {
		return true
	}
	u, _ := url.Parse(raw)
	if u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") {
		return false
	}
	// Compare the raw strings so escaped paths, queries and all other components stay bound.
	for _, candidate := range registered {
		v, err := url.Parse(candidate)
		if err == nil && v.Hostname() == u.Hostname() && strings.Replace(raw, "://"+u.Host, "://"+v.Host, 1) == candidate {
			return true
		}
	}
	return false
}
