// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { createFileRoute } from "@tanstack/react-router";

import { requireAdministration } from "@root/router/Guards";
import AdminElevationGate from "@views/Settings/Common/AdminElevationGate";
import OAuthResourcesView from "@views/Settings/OAuth/OAuthResourcesView";

export const Route = createFileRoute("/settings/oauth-resources")({
    beforeLoad: requireAdministration("oauth_resources"),
    component: OAuthResourcesRoute,
});

function OAuthResourcesRoute() {
    return (
        <AdminElevationGate>
            <OAuthResourcesView />
        </AdminElevationGate>
    );
}
