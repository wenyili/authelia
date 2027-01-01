// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { useEffect } from "react";

import { useTranslation } from "react-i18next";
import { Route, Routes, useHref, useLocation } from "react-router";

import { Button } from "@components/UI/Button";
import { IndexRoute, SecuritySubRoute, SettingsTwoFactorAuthenticationSubRoute } from "@constants/Routes";
import { Flow, RedirectionURL } from "@constants/SearchParams";
import { useRouterNavigate } from "@hooks/RouterNavigate";
import { useAutheliaState } from "@hooks/State";
import { useUserInfoGET } from "@hooks/UserInfo";
import SettingsLayout from "@layouts/SettingsLayout";
import { AuthenticationLevel } from "@services/State";
import OAuthResourceSettings from "@views/Settings/OAuth/OAuthResourceSettings";
import SecurityView from "@views/Settings/Security/SecurityView";
import SettingsView from "@views/Settings/SettingsView";
import TwoFactorAuthenticationView from "@views/Settings/TwoFactorAuthentication/TwoFactorAuthenticationView";

const SettingsRouter = function () {
    const { t } = useTranslation("settings");
    const [user, fetchUser, loadingUser, userError] = useUserInfoGET();
    useEffect(() => {
        fetchUser();
    }, [fetchUser]);
    const navigate = useRouterNavigate();
    const location = useLocation();
    const returnPath = useHref(location);
    const [state, fetchState, , fetchStateError] = useAutheliaState();

    useEffect(() => {
        fetchState();
    }, [fetchState]);

    useEffect(() => {
        if (fetchStateError || (state && state.authentication_level < AuthenticationLevel.OneFactor)) {
            const params = new URLSearchParams(location.search);
            if (params.has(Flow) || params.has(RedirectionURL)) {
                navigate(IndexRoute);
            } else {
                navigate(
                    IndexRoute,
                    true,
                    true,
                    true,
                    new URLSearchParams({ [RedirectionURL]: window.location.origin + returnPath }),
                );
            }
        }
    }, [state, fetchStateError, navigate, location.search, returnPath]);

    let resourcePage;
    if (user?.oauth_resources) {
        resourcePage = <OAuthResourceSettings user={user} />;
    } else {
        let message = t("Checking access");
        if (user) message = t("Your account does not have access to OAuth resource management.");
        else if (userError && !loadingUser) message = t("Could not load account permissions.");
        resourcePage = (
            <section className="mx-auto grid max-w-md gap-4 rounded-lg bg-card p-4 text-card-foreground">
                <h1 className="text-xl font-semibold">{t("OAuth resources and clients")}</h1>
                <p role="status">{message}</p>
                {!user && userError && !loadingUser && <Button onClick={fetchUser}>{t("Reload")}</Button>}
            </section>
        );
    }

    return (
        <SettingsLayout oauthResources={user?.oauth_resources}>
            <Routes>
                <Route path={IndexRoute} element={<SettingsView />} />
                <Route path="/oauth-resources" element={resourcePage} />
                <Route path={SecuritySubRoute} element={<SecurityView />} />
                <Route path={SettingsTwoFactorAuthenticationSubRoute} element={<TwoFactorAuthenticationView />} />
            </Routes>
        </SettingsLayout>
    );
};

export default SettingsRouter;
