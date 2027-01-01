// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauthregistry

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResourcePolicy(t *testing.T) {
	r := Resource{URI: "https://api.example.test/", Name: "Documents", Enabled: true, Group: "editors", Level: "two_factor",
		Scopes: []Scope{{Name: "read", Description: "Read documents"}}, WebURL: "https://web.example.test/files"}
	old := Settings{Revision: 2, MaxClients: 10, PerMinute: 2}
	next := old
	next.Resources = []Resource{r}
	require.NoError(t, next.Validate(old))
	next.VersionResources(old)
	assert.EqualValues(t, 3, next.Resources[0].Version)
	for _, tc := range []struct {
		target  string
		matches bool
	}{
		{"https://WEB.example.test:443/files/report", true}, {"https://web.example.test./files", true},
		{"https://web.example.test/public/../files/report", true}, {"https://web.example.test/files2", false},
		{"https://other.example.test/files", false},
	} {
		u, err := url.Parse(tc.target)
		require.NoError(t, err)
		assert.Equal(t, tc.matches, next.WebResource(u) != nil, tc.target)
	}
	old = next
	old.Revision = 3
	next.Resources = []Resource{r}
	next.Resources[0].Version = 1000
	next.VersionResources(old)
	assert.EqualValues(t, 3, next.Resources[0].Version)
	next.Resources[0].Group = "authors"
	next.VersionResources(old)
	assert.EqualValues(t, 4, next.Resources[0].Version)
	next.Resources[0].Scopes = []Scope{{Name: "offline_access", Description: "Reserved"}}
	assert.Error(t, next.Validate(old))
	next.Resources = nil
	assert.Error(t, next.Validate(old))
}

func TestRegistrationCallbacks(t *testing.T) {
	for _, raw := range []string{"https://new.example.test/cb?key=value", "http://127.0.0.1:8080/cb", "http://[::1]/cb", "http://localhost:9000/return"} {
		assert.True(t, ValidRedirect(raw), raw)
	}
	for _, raw := range []string{"http://client.example.test/cb", "/callback", "https:///cb", "https://u@client.example.test/cb", "http://localhost/cb#fragment", "https://*.example.test/cb", "https://example.test:65536/cb", "https://[localhost]/cb", "http://127.0.0.1:0/cb", "https://example.test/c b"} {
		assert.False(t, ValidRedirect(raw), raw)
	}
	registered := []string{"https://one.example.test/cb", "http://[::1]:8000/cb?state=1"}
	assert.True(t, MatchesRedirect(registered[0], registered))
	assert.True(t, MatchesRedirect("http://[::1]:9090/cb?state=1", registered))
	for _, raw := range []string{"https://two.example.test/cb", "http://[::1]:9090/other?state=1", "http://[::1]:9090/cb?state=2"} {
		assert.False(t, MatchesRedirect(raw, registered), raw)
	}
}
