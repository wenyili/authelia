// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { act, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";

import { useAutheliaState } from "@hooks/State";
import { useUserInfoGET } from "@hooks/UserInfo";
import SettingsRouter from "@views/Settings/SettingsRouter";

const mockNavigate = vi.fn();

vi.mock("react-i18next", () => ({
    useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock("@hooks/UserInfo", () => ({ useUserInfoGET: vi.fn() }));
const fetchUserInfo = vi.fn();

vi.mock("@hooks/State", () => ({
    useAutheliaState: vi.fn(),
}));

vi.mock("@hooks/RouterNavigate", () => ({
    useRouterNavigate: () => mockNavigate,
}));

vi.mock("@constants/Routes", () => ({
    IndexRoute: "/",
    SecuritySubRoute: "/security",
    SettingsRoute: "/settings",
    SettingsTwoFactorAuthenticationSubRoute: "/two-factor-authentication",
}));

vi.mock("@layouts/SettingsLayout", () => ({
    default: (props: any) => <div>{props.children}</div>,
}));

vi.mock("@views/Settings/SettingsView", () => ({
    default: () => <div data-testid="settings-view" />,
}));

vi.mock("@views/Settings/Security/SecurityView", () => ({
    default: () => <div data-testid="security-view" />,
}));

vi.mock("@views/Settings/TwoFactorAuthentication/TwoFactorAuthenticationView", () => ({
    default: () => <div data-testid="2fa-view" />,
}));

beforeEach(() => {
    mockNavigate.mockReset();
    fetchUserInfo.mockReset();
    vi.mocked(useUserInfoGET).mockReturnValue([undefined, fetchUserInfo, false, undefined]);
});

afterEach(() => {
    vi.restoreAllMocks();
});

it("renders without crashing", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.mocked(useAutheliaState).mockReturnValue([
        { authentication_level: 1, factor_knowledge: true, username: "test" },
        vi.fn(),
        false,
        undefined,
    ]);
    await act(async () => {
        render(
            <MemoryRouter initialEntries={["/settings"]}>
                <SettingsRouter />
            </MemoryRouter>,
        );
    });
});

it("unauthenticated state calls navigate to index route", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.mocked(useAutheliaState).mockReturnValue([
        { authentication_level: 0, factor_knowledge: false, username: "" },
        vi.fn(),
        false,
        undefined,
    ]);
    await act(async () => {
        render(
            <MemoryRouter initialEntries={["/settings/oauth-resources?tab=clients#list"]}>
                <SettingsRouter />
            </MemoryRouter>,
        );
    });
    expect(mockNavigate).toHaveBeenCalledWith(
        "/",
        true,
        true,
        true,
        new URLSearchParams({ rd: window.location.origin + "/settings/oauth-resources?tab=clients#list" }),
    );
});

it("fetchStateError calls navigate to index route", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.mocked(useAutheliaState).mockReturnValue([undefined, vi.fn(), false, new Error("test")]);
    await act(async () => {
        render(
            <MemoryRouter initialEntries={["/settings"]}>
                <SettingsRouter />
            </MemoryRouter>,
        );
    });
    expect(mockNavigate).toHaveBeenCalledWith(
        "/",
        true,
        true,
        true,
        new URLSearchParams({ rd: window.location.origin + "/settings" }),
    );
});

it("authenticated state does not call navigate", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.mocked(useAutheliaState).mockReturnValue([
        { authentication_level: 1, factor_knowledge: true, username: "test" },
        vi.fn(),
        false,
        undefined,
    ]);
    await act(async () => {
        render(
            <MemoryRouter initialEntries={["/settings"]}>
                <SettingsRouter />
            </MemoryRouter>,
        );
    });
    expect(mockNavigate).not.toHaveBeenCalled();
});

it("shows the status of a direct resource management link while loading and when access is denied", () => {
    vi.mocked(useAutheliaState).mockReturnValue([
        { authentication_level: 1, factor_knowledge: true, username: "test" },
        vi.fn(),
        false,
        undefined,
    ]);
    const route = () => (
        <MemoryRouter initialEntries={["/oauth-resources"]}>
            <SettingsRouter />
        </MemoryRouter>
    );
    const { rerender } = render(route());
    expect(screen.getByRole("status")).toHaveTextContent("Checking access");
    vi.mocked(useUserInfoGET).mockReturnValue([undefined, fetchUserInfo, false, new Error("offline")]);
    rerender(route());
    expect(screen.getByRole("status")).toHaveTextContent("Could not load account permissions.");
    const calls = fetchUserInfo.mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect(fetchUserInfo).toHaveBeenCalledTimes(calls + 1);
    vi.mocked(useUserInfoGET).mockReturnValue([
        {
            display_name: "Test",
            emails: [],
            has_duo: false,
            has_totp: false,
            has_webauthn: false,
            method: 1,
            oauth_resources: false,
        },
        fetchUserInfo,
        false,
        undefined,
    ]);
    rerender(route());
    expect(screen.getByRole("status")).toHaveTextContent(
        "Your account does not have access to OAuth resource management.",
    );
    expect(screen.queryByRole("button", { name: "Reload" })).toBeNull();
});
