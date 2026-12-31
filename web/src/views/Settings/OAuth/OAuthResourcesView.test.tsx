// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { fireEvent, render, screen, waitFor } from "@testing-library/react";

import { loadRegistry, saveRegistry } from "@services/OAuthResources";
import OAuthResourcesView from "@views/Settings/OAuth/OAuthResourcesView";

const translate = (key: string) => key;
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: translate }) }));
vi.mock("@services/OAuthResources", () => ({
    disableClient: vi.fn(),
    loadRegistry: vi.fn(),
    saveRegistry: vi.fn(),
}));

it("starts empty and saves a resource with administrator-defined scope and admission policy", async () => {
    vi.mocked(loadRegistry).mockResolvedValue({
        clients: [],
        settings: {
            auth_methods: ["none"],
            https_callbacks: [],
            issuer: "https://issuer.example.test",
            loopback: false,
            max_clients: 10,
            open: false,
            per_minute: 1,
            resources: [],
            revision: 0,
        },
        static_clients: [],
    });
    render(<OAuthResourcesView />);
    fireEvent.click(await screen.findByText("Add resource"));
    const fill = (label: string, value: string) =>
        fireEvent.change(screen.getByLabelText(label), { target: { value } });
    fill("Display name", "Reports");
    fill("Resource URI", "https://reports.example.test/api");
    fill("Admission group", "auditors");
    fireEvent.click(screen.getByText("Add permission"));
    fill("Scope", "reports.read");
    fill("Consent description", "Read reports");
    fireEvent.click(screen.getByLabelText("Enable resource"));
    fireEvent.click(screen.getByText("Save"));
    await waitFor(() =>
        expect(saveRegistry).toHaveBeenCalledWith(
            expect.objectContaining({
                resources: [
                    expect.objectContaining({
                        enabled: true,
                        group: "auditors",
                        name: "Reports",
                        scopes: [{ description: "Read reports", name: "reports.read" }],
                        uri: "https://reports.example.test/api",
                    }),
                ],
                revision: 0,
            }),
        ),
    );
});
