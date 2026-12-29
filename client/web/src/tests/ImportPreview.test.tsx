import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ImportPreview } from "@/features/vault/components/import-preview";
import { buildCandidates } from "@/features/vault/utils/import-candidates";
import { decryptEntry } from "@/features/vault/utils/vault-crypto";
import { ApiError } from "@/lib/api-client";
import { generateVaultKey } from "@/lib/crypto";
import { useVaultStore } from "@/stores/useVaultStore";
import type { VaultEntry, VaultEntryPlaintext } from "@/types/vault-types";

const api = vi.hoisted(() => ({ upsertEntry: vi.fn(), toast: vi.fn(), addIconsBatch: vi.fn() }));
vi.mock("@/stores/useIconLibraryStore", () => ({
  useIconLibraryStore: (select: (s: object) => unknown) => select({ addIconsBatch: api.addIconsBatch }),
}));
vi.mock("@/features/vault/api/vault-api", () => ({ upsertEntry: api.upsertEntry }));
vi.mock("@/hooks/use-toast", () => ({ useToast: () => ({ toast: api.toast }) }));
vi.mock("@/lib/api-client", async (orig) => ({
  ...(await orig<typeof import("@/lib/api-client")>()),
  apiClient: { post: vi.fn(async () => undefined) },
}));

const SECRET = "JBSWY3DPEHPK3PXP";
const OTHER = "MFRGGZDFMZTWQ2LK";
const account = (issuer: string, secret = SECRET): VaultEntryPlaintext => ({
  issuer, accountName: "alice", secret, algorithm: "SHA1", digits: 6, period: 30,
});
const stored = (issuer: string): VaultEntry => ({ ...account(issuer), id: `id-${issuer}`, version: 3 });

function preview(rows: VaultEntryPlaintext[], vault: VaultEntry[]) {
  useVaultStore.getState().unlock(vault);
  render(<ImportPreview candidates={buildCandidates(rows, vault)} onFinished={() => {}} />);
}

beforeEach(() => {
  api.upsertEntry.mockReset().mockResolvedValue({ entryVersion: 4 });
  api.toast.mockReset();
  api.addIconsBatch.mockReset().mockResolvedValue({ added: 1, duplicates: 0, overflow: 0 });
  useVaultStore.getState().setVaultKey(generateVaultKey());
});

describe("importing accounts the vault already has", () => {
  it("says which have another secret, and by default replaces nothing", async () => {
    preview([account("Same"), account("Changed", OTHER)], [stored("Same"), stored("Changed")]);

    expect(screen.getByText("duplicate")).toBeInTheDocument();
    expect(screen.getByText("different codes")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Import 1 entry" }));

    await waitFor(() => expect(api.toast).toHaveBeenCalled());
    expect(api.upsertEntry).toHaveBeenCalledTimes(1);
    expect(api.upsertEntry.mock.calls[0][2]).toBe(0);
    expect(useVaultStore.getState().entries.map(e => [e.accountName, e.secret])).toEqual([
      ["alice", SECRET], ["alice", SECRET], ["alice (2)", OTHER],
    ]);
  });

  it("keeps the icon when overwriting from a file without icons", async () => {
    preview([account("Changed", OTHER)], [{ ...stored("Changed"), icon: "data:image/png;base64,AA==" }]);

    await userEvent.click(screen.getByRole("button", { name: "Overwrite" }));
    await userEvent.click(screen.getByRole("button", { name: "Import 1 entry" }));

    await waitFor(() => expect(api.toast).toHaveBeenCalled());
    const [id, payload, version] = api.upsertEntry.mock.calls[0];
    expect(version).toBe(3);
    expect(await decryptEntry(useVaultStore.getState().vaultKey!, payload, id)).toMatchObject({
      secret: OTHER, icon: "data:image/png;base64,AA==",
    });
  });

  it("carries on when the server refuses one, and says which", async () => {
    api.upsertEntry.mockRejectedValueOnce(new ApiError(409, "Version conflict"));
    preview([account("A"), account("B")], []);

    await userEvent.click(screen.getByRole("button", { name: "Import 2 entries" }));

    await waitFor(() => expect(api.toast).toHaveBeenCalled());
    expect(useVaultStore.getState().entries.map(e => e.issuer)).toEqual(["B"]);
    expect(api.toast).toHaveBeenCalledWith("Imported 1 entries. Not imported: A / alice (Version conflict)", "error");
  });

  it("highlights an action for all duplicates only while they all have it", async () => {
    preview([account("A"), account("B")], [stored("A"), stored("B")]);
    const skipAll = screen.getByRole("button", { name: "Skip" });
    const before = skipAll.className;
    const unselected = screen.getByRole("button", { name: "Overwrite" }).className;
    expect(before).not.toBe(unselected);

    await userEvent.selectOptions(screen.getAllByRole("combobox")[0], "overwrite");

    expect(skipAll.className).toBe(unselected);
  });

  it("adds no icon to My Icons for an account the server refused", async () => {
    api.upsertEntry.mockRejectedValueOnce(new ApiError(409, "Version conflict"));
    preview([
      { ...account("A"), icon: "data:image/png;base64,AA==" },
      { ...account("B"), icon: "data:image/png;base64,BB==" },
    ], []);

    await userEvent.click(screen.getByRole("button", { name: "Import 2 entries" }));

    await waitFor(() => expect(api.toast).toHaveBeenCalled());
    expect(api.addIconsBatch.mock.calls[0][1].map((i: { label: string }) => i.label)).toEqual(["B"]);
  });

  it("still reports a refused account when a later error stops the import", async () => {
    api.upsertEntry
      .mockRejectedValueOnce(new ApiError(409, "Version conflict"))
      .mockRejectedValueOnce(new ApiError(403, "Account is disabled"));
    preview([account("A"), account("B")], []);

    await userEvent.click(screen.getByRole("button", { name: "Import 2 entries" }));

    await waitFor(() => expect(api.toast).toHaveBeenCalledWith(
      "Account is disabled. Not imported: A / alice (Version conflict)", "error"));
  });

  it("stops at an error that would hit every entry", async () => {
    api.upsertEntry.mockRejectedValue(new ApiError(403, "Account is disabled"));
    preview([account("A"), account("B")], []);

    await userEvent.click(screen.getByRole("button", { name: "Import 2 entries" }));

    await waitFor(() => expect(api.toast).toHaveBeenCalledWith("Account is disabled", "error"));
    expect(api.upsertEntry).toHaveBeenCalledTimes(1);
  });
});
