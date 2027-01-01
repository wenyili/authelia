// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package middlewares

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"github.com/valyala/fasthttp"
	"slices"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/session"
)

// Require1FA check if user has enough permissions to execute the next handler.
func Require1FA(next RequestHandler) RequestHandler {
	return func(ctx *AutheliaCtx) {
		if s, err := ctx.GetSession(); err != nil || s.AuthenticationLevel(ctx.Configuration.WebAuthn.EnablePasskey2FA) < authentication.OneFactor {
			ctx.ReplyForbidden()
			return
		}

		next(ctx)
	}
}

// RequireElevated requires various elevation criteria.
func RequireElevated(next RequestHandler) RequestHandler {
	return func(ctx *AutheliaCtx) {
		var (
			userSession session.UserSession
			err         error
		)
		if userSession, err = ctx.GetSession(); err != nil {
			ctx.Logger.WithError(err).Error("Error occurred attempting to lookup user session during an elevation check.")

			if err = ctx.ReplyJSON(OKResponse{Status: "KO", Data: ElevatedForbiddenResponse{FirstFactor: true}}, fasthttp.StatusForbidden); err != nil {
				ctx.Logger.WithError(err).Error("Error occurred encoding JSON response during an elevation check.")
			}

			return
		}

		if userSession.AuthenticationLevel(ctx.Configuration.WebAuthn.EnablePasskey2FA) < authentication.OneFactor {
			ctx.Logger.Warn("An anonymous user attempted to access an elevated protected endpoint.")

			if err = ctx.ReplyJSON(OKResponse{Status: "KO", Data: ElevatedForbiddenResponse{FirstFactor: true}}, fasthttp.StatusForbidden); err != nil {
				ctx.Logger.WithError(err).Error("Error occurred encoding JSON response during an elevation check.")
			}

			return
		}

		if !handleRequireElevatedShouldDoNext(ctx, &userSession) {
			return
		}

		next(ctx)
	}
}

func handleRequireElevatedShouldDoNext(ctx *AutheliaCtx, userSession *session.UserSession) (doNext bool) {
	var err error

	level := userSession.AuthenticationLevel(ctx.Configuration.WebAuthn.EnablePasskey2FA)

	if ctx.Configuration.IdentityValidation.ElevatedSession.SkipSecondFactor && level >= authentication.TwoFactor {
		ctx.Logger.WithFields(map[string]any{"user": userSession.Username}).Trace("The user session elevation was not checked as the user has performed second factor authentication and the policy to skip this is enabled.")

		return true
	}

	if ctx.Configuration.IdentityValidation.ElevatedSession.RequireSecondFactor && level < authentication.TwoFactor {
		var info model.UserInfo

		if info, err = ctx.Providers.StorageProvider.LoadUserInfo(ctx, userSession.Username); err != nil {
			ctx.Logger.WithError(err).Error("Error occurred attempting to lookup user information during a elevation check.")

			if err = ctx.ReplyJSON(OKResponse{Status: "KO", Data: ElevatedForbiddenResponse{SecondFactor: true}}, fasthttp.StatusForbidden); err != nil {
				ctx.Logger.WithError(err).Error("Error occurred encoding JSON response during an elevation check.")
			}

			return
		}

		if info.HasTOTP || info.HasWebAuthn || info.HasDuo {
			ctx.Logger.WithFields(map[string]any{"user": userSession.Username}).Info("The user session elevation was not checked as the user must have also performed second factor authentication.")

			if err = ctx.ReplyJSON(OKResponse{Status: "KO", Data: ElevatedForbiddenResponse{SecondFactor: true}}, fasthttp.StatusForbidden); err != nil {
				ctx.Logger.WithError(err).Error("Error occurred encoding JSON response during an elevation check.")
			}

			return
		}
	}

	if userSession.Elevations.User == nil {
		if err = ctx.ReplyJSON(OKResponse{Status: "KO", Data: ElevatedForbiddenResponse{Elevation: true}}, fasthttp.StatusForbidden); err != nil {
			ctx.Logger.WithError(err).Error("Error occurred encoding JSON response during an elevation check.")
		}

		return
	}

	return handleRequireElevatedShouldDoNextValidate(ctx, userSession)
}

func handleRequireElevatedShouldDoNextValidate(ctx *AutheliaCtx, userSession *session.UserSession) (doNext bool) {
	var err error

	invalid := false

	if ctx.GetClock().Now().After(userSession.Elevations.User.Expires) {
		invalid = true

		ctx.Logger.WithFields(map[string]any{"user": userSession.Username, "expired": userSession.Elevations.User.Expires.Unix()}).Info("The user session elevation was expired. It will be destroyed and the users access will be forbidden.")
	}

	if !ctx.RemoteIP().Equal(userSession.Elevations.User.RemoteIP) {
		invalid = true

		ctx.Logger.WithFields(map[string]any{"user": userSession.Username, "expected_ip": userSession.Elevations.User.RemoteIP.String()}).Warn("The user session elevation did not have a matching IP. It will be destroyed and the users access will be forbidden.")
	}

	if invalid {
		userSession.Elevations.User = nil

		if err = ctx.SaveSession(*userSession); err != nil {
			ctx.Logger.WithError(err).Error("Error occurred trying to save the user session after a policy constraint violation occurred.")
		}

		if err = ctx.ReplyJSON(OKResponse{Status: "KO", Data: ElevatedForbiddenResponse{Elevation: true}}, fasthttp.StatusForbidden); err != nil {
			ctx.Logger.WithError(err).Error("Error occurred encoding JSON response during an elevation check.")
		}

		return
	}

	return true
}

// RequireAdminUser checks if user has the correct admin group to execute the next handler.
func RequireAdminUser(next RequestHandler) RequestHandler {
	return func(ctx *AutheliaCtx) {
		adminGroup := ctx.Configuration.Administration.AdminGroup

		s, err := ctx.GetSession()
		if err != nil {
			ctx.ReplyForbidden()
			return
		}

		if s.AuthenticationLevel(ctx.Configuration.WebAuthn.EnablePasskey2FA) < authentication.OneFactor {
			ctx.ReplyForbidden()
			return
		}

		var details *authentication.UserDetails

		if details, err = ctx.GetUserProvider().GetDetails(s.Username); err != nil || details == nil {
			ctx.Logger.WithError(err).WithFields(map[string]any{"username": s.Username}).Error("Error occurred loading the user details while checking the administrator group membership.")

			ctx.ReplyForbidden()

			return
		}

		if !slices.Contains(details.Groups, adminGroup) {
			ctx.Logger.WithFields(map[string]any{"username": s.Username}).Debug("The user is not a member of the administrator group.")

			ctx.ReplyForbidden()

			return
		}

		next(ctx)
	}
}

// RequireAdminElevated requires the user to be a member of the administrator group, to have recently authenticated
// as required by the administrator elevated session, to have performed second factor authentication when required, and
// to have a valid administrator elevation. The group membership is always checked against the uncached user details.
func RequireAdminElevated(next RequestHandler) RequestHandler {
	return func(ctx *AutheliaCtx) {
		userSession, err := ctx.GetSession()
		if err != nil {
			ctx.Logger.WithError(err).Error("Error occurred attempting to lookup user session during an administrator elevation check.")

			replyAdminElevatedForbidden(ctx, AdminElevatedForbiddenResponse{FirstFactor: true})

			return
		}

		level := userSession.AuthenticationLevel(ctx.Configuration.WebAuthn.EnablePasskey2FA)

		if level < authentication.OneFactor {
			ctx.Logger.Warn("An anonymous user attempted to access an administrator elevated protected endpoint.")

			replyAdminElevatedForbidden(ctx, AdminElevatedForbiddenResponse{FirstFactor: true})

			return
		}

		if !isAdminUserUncached(ctx, &userSession) {
			ctx.ReplyForbidden()

			return
		}

		if state := GetAdminReauthenticationState(ctx, &userSession); state.Required {
			ctx.Logger.WithFields(map[string]any{"username": userSession.Username}).Info("The administrator session elevation was not checked as the user must reauthenticate.")

			replyAdminElevatedForbidden(ctx, AdminElevatedForbiddenResponse{Reauthentication: true})

			return
		}

		if ctx.Configuration.Administration.ElevatedSession.RequireSecondFactor && level < authentication.TwoFactor {
			ctx.Logger.WithFields(map[string]any{"username": userSession.Username}).Info("The administrator session elevation was not checked as the user must have also performed second factor authentication.")

			replyAdminElevatedForbidden(ctx, AdminElevatedForbiddenResponse{SecondFactor: true})

			return
		}

		if !isAdminElevationValid(ctx, &userSession) || userSession.Elevations.AdminBinding == "" || subtle.ConstantTimeCompare([]byte(userSession.Elevations.AdminBinding), ctx.Request.Header.Cookie(AdminBindingCookie)) != 1 {
			replyAdminElevatedForbidden(ctx, AdminElevatedForbiddenResponse{AdminElevation: true})

			return
		}

		next(ctx)
	}
}

func isAdminUserUncached(ctx *AutheliaCtx, userSession *session.UserSession) (admin bool) {
	details, err := ctx.GetUserProvider().GetDetails(userSession.Username)

	switch {
	case err != nil || details == nil:
		ctx.Logger.WithError(err).WithFields(map[string]any{"username": userSession.Username}).Error("Error occurred loading the user details during an administrator elevation check.")
	case !slices.Contains(details.Groups, ctx.Configuration.Administration.AdminGroup):
		ctx.Logger.WithFields(map[string]any{"username": userSession.Username}).Warn("A user who is not a member of the administrator group attempted to access an administrator elevated protected endpoint.")
	default:
		return true
	}

	if userSession.Elevations.Admin != nil {
		destroyAdminElevation(ctx, userSession)
	}

	return false
}

func isAdminElevationValid(ctx *AutheliaCtx, userSession *session.UserSession) (valid bool) {
	if userSession.Elevations.Admin == nil {
		return false
	}

	valid = true

	if ctx.GetClock().Now().After(userSession.Elevations.Admin.Expires) {
		valid = false

		ctx.Logger.WithFields(map[string]any{"username": userSession.Username, "expired": userSession.Elevations.Admin.Expires.Unix()}).Info("The administrator session elevation was expired. It will be destroyed and the users access will be forbidden.")
	}

	if !ctx.RemoteIP().Equal(userSession.Elevations.Admin.RemoteIP) {
		valid = false

		ctx.Logger.WithFields(map[string]any{"username": userSession.Username, "expected_ip": userSession.Elevations.Admin.RemoteIP.String()}).Warn("The administrator session elevation did not have a matching IP. It will be destroyed and the users access will be forbidden.")
	}

	if !valid {
		destroyAdminElevation(ctx, userSession)

		return false
	}

	var err error

	if valid, err = IsAdminElevationRecordValid(ctx, userSession); err != nil {
		ctx.Logger.WithError(err).WithFields(map[string]any{"username": userSession.Username}).Error("Error occurred loading the administrator session elevation record. The users access will be forbidden.")

		return false
	}

	if !valid {
		ctx.Logger.WithFields(map[string]any{"username": userSession.Username}).Warn("The administrator session elevation was revoked or is otherwise no longer valid. It will be destroyed and the users access will be forbidden.")

		userSession.Elevations.Admin = nil

		destroyAdminElevation(ctx, userSession)
	}

	return valid
}

// IsAdminElevationRecordValid checks the stored record of the administrator session elevation of a user session. The
// record is the one-time code consumed to create the elevation, and it's only valid if it exists, was issued to the
// user of the session for an administrator session elevation, was consumed, and has not been revoked. An error is only
// returned when the record could not be loaded.
func IsAdminElevationRecordValid(ctx *AutheliaCtx, userSession *session.UserSession) (valid bool, err error) {
	if userSession.Elevations.Admin == nil {
		return false, nil
	}

	var code *model.OneTimeCode

	if code, err = ctx.Providers.StorageProvider.LoadOneTimeCodeByID(ctx, userSession.Elevations.Admin.ID); err != nil {
		return false, err
	}

	if code == nil {
		return false, nil
	}

	return code.Intent == model.OTCIntentAdminSessionElevation && code.Username == userSession.Username &&
		code.ConsumedAt.Valid && !code.RevokedAt.Valid, nil
}

// RevokeAdminElevation revokes the stored record of the administrator session elevation of a user session and removes
// the elevation from the user session. The elevation is removed even when revoking the record fails, and the user
// session is not saved.
func RevokeAdminElevation(ctx *AutheliaCtx, userSession *session.UserSession) (err error) {
	if userSession.Elevations.Admin == nil {
		return nil
	}

	id := userSession.Elevations.Admin.ID

	userSession.Elevations.Admin = nil
	userSession.Elevations.AdminBinding = ""

	code, err := ctx.Providers.StorageProvider.LoadOneTimeCodeByID(ctx, id)
	if err != nil {
		return err
	}
	if code == nil {
		return nil
	}
	if err = ctx.Providers.StorageProvider.RevokeOneTimeCode(ctx, code.PublicID, model.NewIP(ctx.RemoteIP())); err != nil {
		return fmt.Errorf("error revoking the administrator session elevation record: %w", err)
	}

	return nil
}

func destroyAdminElevation(ctx *AutheliaCtx, userSession *session.UserSession) {
	if err := RevokeAdminElevation(ctx, userSession); err != nil {
		ctx.Logger.WithError(err).WithFields(map[string]any{"username": userSession.Username}).Error("Error occurred trying to revoke the administrator session elevation.")
	}

	if err := ctx.SaveSession(*userSession); err != nil {
		ctx.Logger.WithError(err).Error("Error occurred trying to save the user session after destroying the administrator session elevation.")
	}
}

func replyAdminElevatedForbidden(ctx *AutheliaCtx, response AdminElevatedForbiddenResponse) {
	_ = ctx.ReplyJSON(OKResponse{Status: "KO", Data: response}, fasthttp.StatusForbidden)
}

const AdminBindingCookie = "__Host-authelia_oauth_admin"

const oauthPasswordCookie = "__Host-authelia_oauth_password"

func isAdminPortalOrigin(ctx *AutheliaCtx) bool {
	expected := ctx.GetSessionConfig().AutheliaURL
	actual, err := ctx.IssuerURL()
	return err == nil && expected != nil && expected.Scheme == "https" && actual.Scheme == expected.Scheme && actual.Host == expected.Host &&
		(ctx.IsGet() || string(ctx.Request.Header.Peek("Origin")) == expected.Scheme+"://"+expected.Host)
}

// BindOAuthPasswordSession ties a successful portal password check to this browser on the issuer host.
func BindOAuthPasswordSession(ctx *AutheliaCtx, s *session.UserSession) {
	a := ctx.Configuration.Administration
	if !a.OAuthResourcesEnabled() || !a.OAuthResourcePasswordOnly || !slices.Contains(s.Groups, a.AdminGroup) || !isAdminPortalOrigin(ctx) {
		return
	}
	s.Elevations.OAuthPasswordBinding = rand.Text()
	cookie := fasthttp.AcquireCookie()
	defer fasthttp.ReleaseCookie(cookie)
	cookie.SetKey(oauthPasswordCookie)
	cookie.SetValue(s.Elevations.OAuthPasswordBinding)
	cookie.SetPath("/")
	cookie.SetSecure(true)
	cookie.SetHTTPOnly(true)
	cookie.SetSameSite(fasthttp.CookieSameSiteStrictMode)
	ctx.Response.Header.SetCookie(cookie)
}

func HasOAuthPasswordSession(ctx *AutheliaCtx, s *session.UserSession) bool {
	binding := s.Elevations.OAuthPasswordBinding
	return binding != "" && subtle.ConstantTimeCompare([]byte(binding), ctx.Request.Header.Cookie(oauthPasswordCookie)) == 1
}

func RequireOAuthPasswordSession(next RequestHandler) RequestHandler {
	return func(ctx *AutheliaCtx) {
		s, err := ctx.GetSession()
		if err != nil || !HasOAuthPasswordSession(ctx, &s) {
			ctx.ReplyForbidden()
			return
		}
		next(ctx)
	}
}

// RequireAdminOrigin confines management traffic to the configured authentication portal.
func RequireAdminOrigin(next RequestHandler) RequestHandler {
	return func(ctx *AutheliaCtx) {
		if !isAdminPortalOrigin(ctx) {
			ctx.ReplyForbidden()
			return
		}
		next(ctx)
	}
}
