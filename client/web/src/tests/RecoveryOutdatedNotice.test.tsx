import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

vi.mock("@tanstack/react-router", () => ({
  Link: (props: { to: string; children: React.ReactNode }) => <a href={props.to}>{props.children}</a>,
}));
vi.mock("@/features/auth/utils/step-up", () => ({ requestStepUpProof: async () => ({ proof: {} }) }));
vi.mock("@/features/auth/api/auth-api", () => ({ changePassword: async () => ({}) }));
vi.mock("@/features/recovery/utils/regenerate-codes", () => ({
  regenerateRecoveryCodesWithPassword: async () => ["NEWCODE001"],
}));

import { RecoveryOutdatedNotice } from "@/features/recovery/components/recovery-outdated-notice";
import { ChangePasswordForm } from "@/features/settings/components/change-password-form";
import { RecoveryManagement } from "@/features/settings/components/recovery-management";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";

const SESSION = { userId: "u", email: "a@example.com", deviceId: "d", deviceStatus: "approved", role: null };
const notice = () => screen.queryByRole("alert");

describe("RecoveryOutdatedNotice", () => {
  beforeEach(() => {
    cleanup();
    useAuthStore.getState().logout();
  });

  it("warns when the server says recovery is outdated, and links to the settings", () => {
    useAuthStore.getState().login({ ...SESSION, recoveryOutdated: true });
    render(<RecoveryOutdatedNotice />);

    expect(notice()).toHaveTextContent(/recovery codes no longer work/);
    expect(screen.getByRole("link")).toHaveAttribute("href", "/settings");
  });

  it("is not shown otherwise, nor carried over to the next sign-in", () => {
    useAuthStore.getState().login({ ...SESSION, recoveryOutdated: true });
    useAuthStore.getState().login(SESSION);
    render(<RecoveryOutdatedNotice />);

    expect(notice()).toBeNull();
  });

  it("goes away once the codes are regenerated", async () => {
    useAuthStore.getState().login({ ...SESSION, recoveryOutdated: true });
    useVaultStore.getState().setVaultKey(new Uint8Array(32).fill(7));
    render(<><RecoveryOutdatedNotice /><RecoveryManagement /></>);
    expect(notice()).not.toBeNull();

    await userEvent.click(screen.getByRole("button", { name: "Regenerate Recovery Codes" }));
    await userEvent.type(screen.getByLabelText("Password"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Regenerate" }));

    expect(await screen.findByText("NEWCODE001")).toBeInTheDocument();
    expect(notice()).toBeNull();
  });

  it("goes away once the password is changed", { timeout: 30_000 }, async () => {
    useAuthStore.getState().login({ ...SESSION, recoveryOutdated: true });
    useVaultStore.getState().setVaultKey(new Uint8Array(32).fill(7));
    render(<><RecoveryOutdatedNotice /><ChangePasswordForm /></>);

    await userEvent.type(screen.getByLabelText("Current Password"), "Old-Passw0rd-2026");
    await userEvent.type(screen.getByLabelText("New Password"), "New-Passw0rd-2026");
    await userEvent.type(screen.getByLabelText("Confirm New Password"), "New-Passw0rd-2026{Enter}");

    expect(await screen.findByText(/changed successfully/, undefined, { timeout: 20_000 })).toBeInTheDocument();
    expect(notice()).toBeNull();
  });
});
