// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useState } from "react";

import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { Button } from "@components/UI/Button";
import { Input } from "@components/UI/Input";
import { SettingsRoute, SettingsTwoFactorAuthenticationSubRoute } from "@constants/Routes";
import { UserInfo } from "@models/UserInfo";
import { DeleteWithOptionalResponse, Get, PostWithOptionalResponse, PutWithOptionalResponse } from "@services/Client";
import { postFirstFactorReauthenticate } from "@services/Password";
import { getBasePath } from "@utils/BasePath";
import SecondFactorDialog from "@views/Settings/Common/SecondFactorDialog";
import OAuthResourcesView from "@views/Settings/OAuth/OAuthResourcesView";

interface Elevation {
    password_only?: boolean;
    elevated: boolean;
    expires: number;
    has_second_factor: boolean;
    second_factor: boolean;
    require_reauthentication: boolean;
    reauthentication_methods: string[];
}
const endpoint = getBasePath() + "/api/admin/session/elevation";
const secondFactor = {
    can_skip_second_factor: false,
    elevated: false,
    expires: 0,
    factor_knowledge: true,
    require_second_factor: true,
    skip_second_factor: false,
};
export default function OAuthResourceSettings({ user }: { user: UserInfo }) {
    const { t } = useTranslation("settings");
    const [state, setState] = useState<Elevation>();
    const [input, setInput] = useState("");
    const [sent, setSent] = useState(false);
    const [opening, setOpening] = useState(false);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(false);
    const refresh = useCallback(async () => {
        setState(await Get<Elevation>(endpoint));
    }, []);
    useEffect(() => {
        void refresh().catch(() => setError(true));
    }, [refresh]);
    const ready = state?.elevated && !state.require_reauthentication && !state.second_factor;
    useEffect(() => {
        if (!ready || !state) return;
        const timer = setTimeout(
            () => {
                setState(undefined);
                void refresh().catch(() => setError(true));
            },
            Math.max(0, state.expires) * 1000,
        );
        return () => clearTimeout(timer);
    }, [ready, state, refresh]);
    async function perform(action: () => Promise<unknown>) {
        setBusy(true);
        setError(false);
        try {
            await action();
            setInput("");
            await refresh();
        } catch {
            setError(true);
        } finally {
            setBusy(false);
        }
    }
    if (state?.password_only && !state.require_reauthentication) return <OAuthResourcesView />;
    if (ready)
        return (
            <>
                <OAuthResourcesView />
                <Button disabled={busy} onClick={() => void perform(() => DeleteWithOptionalResponse(endpoint))}>
                    {t("End administrator session")}
                </Button>
                {error && <p role="alert">{t("Verification failed")}</p>}
            </>
        );
    const password = state?.require_reauthentication && state.reauthentication_methods.includes("password");
    const second = state?.second_factor || (state?.require_reauthentication && !password);
    return (
        <section className="mx-auto grid max-w-md gap-4">
            <h1 className="text-xl font-semibold">{t("Verify administrator access")}</h1>
            {error && <p role="alert">{t("Verification failed")}</p>}
            {!state ? (
                <Button disabled={busy} onClick={() => void perform(refresh)}>
                    {t("Reload")}
                </Button>
            ) : second ? (
                state.has_second_factor ? (
                    <>
                        <Button onClick={() => setOpening(true)}>{t("Two-Factor Authentication")}</Button>
                        <SecondFactorDialog
                            elevation={secondFactor}
                            info={user}
                            opening={opening}
                            handleOpened={() => setOpening(false)}
                            handleClosed={(ok) => {
                                setOpening(false);
                                if (ok) void perform(refresh);
                            }}
                        />
                    </>
                ) : (
                    <Link to={SettingsRoute + SettingsTwoFactorAuthenticationSubRoute}>
                        {t("Two-Factor Authentication")}
                    </Link>
                )
            ) : password || sent ? (
                <form
                    className="grid gap-3"
                    onSubmit={(e) => {
                        e.preventDefault();
                        void perform(async () => {
                            if (password) await postFirstFactorReauthenticate(input);
                            else {
                                await PutWithOptionalResponse(endpoint, { otc: input });
                                setSent(false);
                            }
                        });
                    }}
                >
                    <label>
                        {t(password ? "Password" : "One-Time Code")}
                        <Input
                            required
                            autoComplete={password ? "current-password" : "one-time-code"}
                            type={password ? "password" : "text"}
                            value={input}
                            onChange={(e) => setInput(e.target.value)}
                        />
                    </label>
                    <Button disabled={busy} type="submit">
                        {t("Verify")}
                    </Button>
                </form>
            ) : (
                <Button
                    disabled={busy}
                    onClick={() =>
                        void perform(async () => {
                            await PostWithOptionalResponse(endpoint, {});
                            setSent(true);
                        })
                    }
                >
                    {t("Send administrator verification code")}
                </Button>
            )}
        </section>
    );
}
