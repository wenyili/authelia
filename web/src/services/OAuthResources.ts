// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { withAdminElevation } from "@services/AdminSessionElevation";
import { Get, PostWithOptionalResponse, PutWithOptionalResponse } from "@services/Client";
import { getBasePath } from "@utils/BasePath";

export interface Resource {
    uri: string;
    name: string;
    enabled: boolean;
    group: string;
    level: string;
    scopes: { name: string; description: string }[];
    web_url: string;
}
export interface Settings {
    revision: number;
    issuer: string;
    open: boolean;
    loopback: boolean;
    auth_methods: string[];
    https_callbacks: string[];
    max_clients: number;
    per_minute: number;
    resources: Resource[];
}
export interface Registry {
    settings: Settings;
    clients: { client_id: string; client_name: string; redirect_uris: string[]; disabled?: boolean }[];
    static_clients: null | string[];
}
const base = getBasePath() + "/api/admin/oauth";
export const loadRegistry = () => withAdminElevation(() => Get<Registry>(base + "/resources"));
export const saveRegistry = (s: Settings) => withAdminElevation(() => PutWithOptionalResponse(base + "/resources", s));
export const disableClient = (id: string) =>
    withAdminElevation(() => PostWithOptionalResponse(base + "/clients/" + encodeURIComponent(id) + "/disable"));
