import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mocks = vi.hoisted(() => ({ changePassword: vi.fn(), regenerate: vi.fn() }));

vi.mock("@/features/auth/utils/step-up", () => ({ requestStepUpProof: async () => ({ proof: {} }) }));
vi.mock("@/features/auth/api/auth-api", () => ({ changePassword: mocks.changePassword }));
vi.mock("@/features/recovery/utils/regenerate-codes", () => ({
  regenerateRecoveryCodesWithPassword: mocks.regenerate,
}));

import { ChangePasswordForm } from "@/features/settings/components/change-password-form";
import { RecoveryManagement } from "@/features/settings/components/recovery-management";
import { ApiError } from "@/lib/api-client";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";

// What OriginValidationFilter answers behind a reverse proxy or AllowedOrigins that don't match the browser's address.
const refusal = new ApiError(403, "Origin not allowed");

describe("a change the server refuses", () => {
  beforeEach(() => {
    cleanup();
    useAuthStore.getState().login({ userId: "u", email: "a@example.com", deviceId: "d", deviceStatus: "approved", role: null });
    useVaultStore.getState().setVaultKey(new Uint8Array(32).fill(7));
    mocks.changePassword.mockRejectedValue(refusal);
    mocks.regenerate.mockRejectedValue(refusal);
  });

  it("shows the server's reason when changing the password", { timeout: 30_000 }, async () => {
    render(<ChangePasswordForm />);
    await userEvent.type(screen.getByLabelText("Current Password"), "old-password");
    await userEvent.type(screen.getByLabelText("New Password"), "N3w-Password!");
    await userEvent.type(screen.getByLabelText("Confirm New Password"), "N3w-Password!");
    await userEvent.click(screen.getByRole("button", { name: "Change Password" }));

    expect(await screen.findByText("Origin not allowed", {}, { timeout: 20_000 })).toBeInTheDocument();
  });

  it("shows the server's reason when regenerating recovery codes", async () => {
    render(<RecoveryManagement />);
    await userEvent.click(screen.getByRole("button", { name: "Regenerate Recovery Codes" }));
    await userEvent.type(screen.getByLabelText("Password"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Regenerate" }));

    expect(await screen.findByText("Origin not allowed")).toBeInTheDocument();
  });
});
