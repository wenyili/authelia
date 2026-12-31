// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useState } from "react";

import axios from "axios";
import { useTranslation } from "react-i18next";

import { Button } from "@components/UI/Button";
import { Input } from "@components/UI/Input";
import { Registry, Resource, Settings, disableClient, loadRegistry, saveRegistry } from "@services/OAuthResources";

const emptyResource = (): Resource => ({
    enabled: false,
    group: "",
    level: "one_factor",
    name: "",
    scopes: [],
    uri: "",
    web_url: "",
});

export default function OAuthResourcesView() {
    const { t } = useTranslation("settings");
    const [data, setData] = useState<Registry>();
    const [draft, setDraft] = useState<Settings>();
    const [tab, setTab] = useState<"clients" | "registration" | "resources">("resources");
    const [edit, setEdit] = useState<null | number>(null);
    const [busy, setBusy] = useState(false);
    const [status, setStatus] = useState("");
    const [failed, setFailed] = useState(false);
    const reload = useCallback(async () => {
        const next = await loadRegistry();
        setData(next);
        setDraft(structuredClone(next.settings));
    }, []);
    useEffect(() => {
        void reload().catch(() => {
            setStatus(t("Unable to load registry"));
            setFailed(true);
        });
    }, [reload, t]);
    async function perform(action?: () => Promise<unknown>) {
        setBusy(true);
        setFailed(false);
        setStatus("");
        try {
            await action?.();
            await reload();
            setEdit(null);
            setStatus(t(action ? "Changes saved" : "Configuration reloaded"));
        } catch (e) {
            setFailed(true);
            if (axios.isAxiosError(e) && e.response?.status === 412)
                setStatus(t("Configuration changed. Reload before saving."));
            else setStatus((axios.isAxiosError(e) && e.response?.data?.message) || t("Unable to save changes"));
        } finally {
            setBusy(false);
        }
    }
    const notice = status && (
        <div role={failed ? "alert" : "status"} className="rounded-md border p-3 text-sm">
            {status}{" "}
            {failed && (
                <Button size="sm" variant="outline" onClick={() => void perform()}>
                    {t("Reload")}
                </Button>
            )}
        </div>
    );
    if (!draft || !data) return <section>{notice || t("Loading")}</section>;
    const r = edit === null ? null : draft.resources[edit];
    function updateResource(patch: Partial<Resource>) {
        setDraft(
            (current) =>
                current && {
                    ...current,
                    resources: current.resources.map((item, i) => (i === edit ? { ...item, ...patch } : item)),
                },
        );
    }
    function changeTab(next: typeof tab) {
        if (JSON.stringify(draft) !== JSON.stringify(data?.settings) && !window.confirm(t("Discard unsaved changes?")))
            return;
        setDraft(structuredClone(data!.settings));
        setEdit(null);
        setStatus("");
        setTab(next);
    }
    return (
        <section className="mx-auto grid w-full max-w-4xl gap-5 px-4 pb-10">
            <h1 className="text-2xl font-semibold">{t("OAuth resources and clients")}</h1>
            <div className="flex flex-wrap gap-2" aria-label={t("OAuth resources and clients")}>
                {(["resources", "registration", "clients"] as const).map((key) => (
                    <Button
                        disabled={busy}
                        key={key}
                        variant={key === tab ? "default" : "outline"}
                        onClick={() => changeTab(key)}
                    >
                        {t({ clients: "Clients", registration: "Registration", resources: "Resources" }[key])}
                    </Button>
                ))}
            </div>
            {notice}
            <fieldset disabled={busy} className="grid gap-4">
                {tab === "resources" && !r && (
                    <>
                        {draft.resources.length === 0 && <p>{t("No resources configured")}</p>}
                        {draft.resources.map((item, i) => (
                            <button
                                className="flex flex-col items-start rounded-lg border p-4 text-left"
                                key={item.uri}
                                onClick={() => setEdit(i)}
                            >
                                <strong>{item.name}</strong>
                                <span className="break-all text-sm">{item.uri}</span>
                                <span>{t(item.enabled ? "Enabled" : "Disabled")}</span>
                            </button>
                        ))}
                        <Button
                            className="justify-self-start"
                            onClick={() => {
                                setEdit(draft.resources.length);
                                setDraft({ ...draft, resources: [...draft.resources, emptyResource()] });
                            }}
                        >
                            {t("Add resource")}
                        </Button>
                    </>
                )}
                {tab === "resources" && r && (
                    <form
                        className="grid gap-4"
                        onSubmit={(e) => {
                            e.preventDefault();
                            void perform(() => saveRegistry(draft));
                        }}
                    >
                        <label>
                            {t("Display name")}
                            <Input required value={r.name} onChange={(e) => updateResource({ name: e.target.value })} />
                        </label>
                        <label>
                            {t("Resource URI")}
                            <Input
                                type="url"
                                required
                                readOnly={edit !== null && edit < data.settings.resources.length}
                                value={r.uri}
                                onChange={(e) => updateResource({ uri: e.target.value })}
                            />
                        </label>
                        <div className="grid gap-4 sm:grid-cols-2">
                            <label>
                                {t("Admission group")}
                                <Input
                                    required={r.enabled}
                                    value={r.group}
                                    onChange={(e) => updateResource({ group: e.target.value })}
                                />
                            </label>
                            <label>
                                {t("Authentication level")}
                                <select
                                    className="block w-full rounded-md border p-2"
                                    value={r.level}
                                    onChange={(e) => updateResource({ level: e.target.value })}
                                >
                                    <option value="one_factor">{t("One factor")}</option>
                                    <option value="two_factor">{t("Two factors")}</option>
                                </select>
                            </label>
                        </div>
                        <label>
                            {t("Protected web URL (optional)")}
                            <Input
                                type="url"
                                value={r.web_url}
                                onChange={(e) => updateResource({ web_url: e.target.value })}
                            />
                        </label>
                        <fieldset className="grid gap-2">
                            <legend>{t("Permissions")}</legend>
                            {r.scopes.map((sc, i) => (
                                <div className="flex flex-wrap gap-2" key={i}>
                                    {(["name", "description"] as const).map((k) => (
                                        <label key={k} className="min-w-40 flex-1">
                                            {t(k === "name" ? "Scope" : "Consent description")}
                                            <Input
                                                required
                                                value={sc[k]}
                                                onChange={(e) =>
                                                    updateResource({
                                                        scopes: r.scopes.map((v, j) =>
                                                            i === j ? { ...v, [k]: e.target.value } : v,
                                                        ),
                                                    })
                                                }
                                            />
                                        </label>
                                    ))}
                                    <Button
                                        type="button"
                                        className="self-end"
                                        variant="outline"
                                        onClick={() => updateResource({ scopes: r.scopes.filter((_, j) => i !== j) })}
                                    >
                                        {t("Remove")}
                                    </Button>
                                </div>
                            ))}
                            <Button
                                type="button"
                                variant="outline"
                                className="justify-self-start"
                                onClick={() => updateResource({ scopes: [...r.scopes, { description: "", name: "" }] })}
                            >
                                {t("Add permission")}
                            </Button>
                        </fieldset>
                        <label>
                            <input
                                type="checkbox"
                                checked={r.enabled}
                                onChange={(e) => updateResource({ enabled: e.target.checked })}
                            />{" "}
                            {t("Enable resource")}
                        </label>
                        <div className="flex gap-2">
                            <Button type="submit">{t("Save")}</Button>
                            <Button
                                type="button"
                                variant="outline"
                                onClick={() => {
                                    setDraft(structuredClone(data.settings));
                                    setEdit(null);
                                }}
                            >
                                {t("Cancel")}
                            </Button>
                        </div>
                    </form>
                )}
                {tab === "registration" && (
                    <form
                        className="grid gap-4"
                        onSubmit={(e) => {
                            e.preventDefault();
                            void perform(() => saveRegistry(draft));
                        }}
                    >
                        <label>
                            <input
                                type="checkbox"
                                checked={draft.open}
                                onChange={(e) => setDraft({ ...draft, open: e.target.checked })}
                            />{" "}
                            {t("Accept new registrations")}
                        </label>
                        <label>
                            <input
                                type="checkbox"
                                checked={draft.loopback}
                                onChange={(e) => setDraft({ ...draft, loopback: e.target.checked })}
                            />{" "}
                            {t("Allow local loopback callbacks")}
                        </label>
                        <label>
                            {t("Allowed HTTPS callbacks (one per line)")}
                            <textarea
                                className="block w-full rounded-md border p-2"
                                rows={4}
                                value={draft.https_callbacks.join("\n")}
                                onChange={(e) =>
                                    setDraft({
                                        ...draft,
                                        https_callbacks: e.target.value ? e.target.value.split("\n") : [],
                                    })
                                }
                            />
                        </label>
                        <fieldset>
                            <legend>{t("Client authentication methods")}</legend>
                            {["none", "client_secret_basic", "client_secret_post"].map((method) => (
                                <label key={method} className="block">
                                    <input
                                        type="checkbox"
                                        checked={draft.auth_methods.includes(method)}
                                        onChange={(e) =>
                                            setDraft({
                                                ...draft,
                                                auth_methods: e.target.checked
                                                    ? [...draft.auth_methods, method]
                                                    : draft.auth_methods.filter((m) => m !== method),
                                            })
                                        }
                                    />{" "}
                                    {method}
                                </label>
                            ))}
                        </fieldset>
                        {(["max_clients", "per_minute"] as const).map((k) => (
                            <label key={k}>
                                {t(
                                    k === "max_clients"
                                        ? "Total registration limit"
                                        : "Registrations per source per minute",
                                )}
                                <Input
                                    type="number"
                                    min={1}
                                    required
                                    value={draft[k]}
                                    onChange={(e) => setDraft({ ...draft, [k]: Number(e.target.value) })}
                                />
                            </label>
                        ))}
                        <Button className="justify-self-start" type="submit">
                            {t("Save")}
                        </Button>
                    </form>
                )}
                {tab === "clients" && (
                    <>
                        <h2 className="font-semibold">{t("Dynamic clients")}</h2>
                        {data.clients.length === 0 && <p>{t("No registered clients")}</p>}
                        {data.clients.map((c) => (
                            <div className="grid gap-1 rounded-lg border p-3" key={c.client_id}>
                                <strong>{c.client_name}</strong>
                                <code>{c.client_id}</code>
                                {c.redirect_uris.map((u) => (
                                    <span key={u} className="break-all">
                                        {u}
                                    </span>
                                ))}
                                <Button
                                    className="justify-self-start"
                                    variant="outline"
                                    disabled={c.disabled}
                                    onClick={() => {
                                        if (window.confirm(t("Disable this client?")))
                                            void perform(() => disableClient(c.client_id));
                                    }}
                                >
                                    {t(c.disabled ? "Disabled" : "Disable client")}
                                </Button>
                            </div>
                        ))}
                        <h2 className="font-semibold">{t("Static clients")}</h2>
                        {data.static_clients?.length ? (
                            data.static_clients.map((id) => <code key={id}>{id}</code>)
                        ) : (
                            <p>{t("No static clients configured")}</p>
                        )}
                    </>
                )}
            </fieldset>
        </section>
    );
}
