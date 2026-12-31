// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package validator

import (
	"errors"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

func validateOAuthAdministration(config *schema.Configuration, v *schema.StructValidator) {
	if !config.Administration.OAuthResourcesEnabled() {
		return
	}
	a := &config.Administration
	if a.AdminGroup == "" {
		a.AdminGroup = schema.DefaultAdministrationConfiguration.AdminGroup
	}
	e := &a.ElevatedSession
	defaults := schema.DefaultAdministrationConfiguration.ElevatedSession
	if e.CodeLifespan == 0 {
		e.CodeLifespan = defaults.CodeLifespan
	}
	if e.ElevationLifespan == 0 {
		e.ElevationLifespan = defaults.ElevationLifespan
	}
	if e.ReauthenticationLifespan == 0 {
		e.ReauthenticationLifespan = e.ElevationLifespan
	}
	if e.CodeLifespan <= 0 || e.ElevationLifespan <= 0 || e.ReauthenticationLifespan < e.ElevationLifespan || e.Characters < 6 || e.Characters > 12 {
		v.Push(errors.New("administration: invalid elevated session lifespans or code length"))
	}
	switch e.RequireReauthentication {
	case "":
		if e.RequireSecondFactor {
			e.RequireReauthentication = "second_factor"
		} else {
			e.RequireReauthentication = "password"
		}
	case "password", "second_factor", "any":
	default:
		v.Push(errors.New("administration: invalid elevated session reauthentication method"))
	}
}
