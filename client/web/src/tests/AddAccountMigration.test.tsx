import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import jsQR from "jsqr";
import { AddAccountDialog } from "@/features/vault/components/add-account-dialog";
import { useVaultStore } from "@/stores/useVaultStore";
import { generateVaultKey } from "@/lib/crypto";
import type { VaultEntry } from "@/types/vault-types";

vi.mock("jsqr", () => ({ default: vi.fn() }));
// The camera is not available here; the dialog is driven through its "Paste URI" mode, which shares the code path
// that a scanned code takes.
vi.mock("@/features/vault/hooks/use-qr-scanner", () => ({
  useQrScanner: () => ({ videoRef: { current: null }, canvasRef: { current: null }, scanning: false, stop: () => {} }),
}));
const upsertEntry = vi.fn(async (_id: string, _payload: string, version: number) => ({ entryVersion: version + 1 }));
vi.mock("@/features/vault/api/vault-api", () => ({ upsertEntry: (...a: Parameters<typeof upsertEntry>) => upsertEntry(...a) }));
vi.mock("@/lib/api-client", async (orig) => ({
  ...(await orig<typeof import("@/lib/api-client")>()),
  apiClient: { post: vi.fn(async () => undefined) },
}));

// Two accounts: Example / alice@example.com (SHA1, 6 digits) and bob (SHA256, 8 digits). The same link the iOS and
// Android clients are tested with.
const MIGRATION =
  "otpauth-migration://offline?data=Ci4KCkhlbGxvId6tvu8SEWFsaWNlQGV4YW1wbGUuY29tGgdFeGFtcGxlIAEoATACChwKDWhlbGxvLCB3b3JsZCESA2JvYhoAIAIoAjACEAE%3D";

async function openPasteMode() {
  const user = userEvent.setup();
  const onAdd = vi.fn();
  const onClose = vi.fn();
  render(<AddAccountDialog open onClose={onClose} onAdd={onAdd} />);
  await user.click(screen.getByRole("button", { name: "Paste URI" }));
  return { user, onAdd, onClose };
}

async function submit(user: ReturnType<typeof userEvent.setup>, text: string) {
  await user.click(screen.getByLabelText("otpauth:// URI"));
  await user.paste(text);
  await user.click(screen.getByRole("button", { name: "Add" }));
}

beforeEach(() => {
  useVaultStore.getState().unlock([]);
  useVaultStore.getState().setVaultKey(generateVaultKey());
  upsertEntry.mockClear();
});

afterEach(() => {
  useVaultStore.getState().lock();
});

describe("a Google Authenticator migration code in Add Account", () => {
  it("opens the import preview instead of adding anything", async () => {
    const { user, onAdd, onClose } = await openPasteMode();

    await submit(user, MIGRATION);

    expect(await screen.findByText(/2 entries found/)).toBeInTheDocument();
    expect(screen.getByText(/Example — alice@example.com/)).toBeInTheDocument();
    expect(onAdd).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it("marks accounts the vault already has as duplicates", async () => {
    const dup: VaultEntry = {
      id: "e1", version: 3, issuer: "Example", accountName: "alice@example.com",
      secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30,
    };
    useVaultStore.getState().unlock([dup]);
    const { user } = await openPasteMode();

    await submit(user, MIGRATION);

    expect(await screen.findByText(/1 duplicate/)).toBeInTheDocument();
  });

  it("saves the accounts only when the import is confirmed, then closes", async () => {
    const { user, onClose } = await openPasteMode();
    await submit(user, MIGRATION);

    await user.click(await screen.findByRole("button", { name: "Import 2 entries" }));

    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(upsertEntry).toHaveBeenCalledTimes(2);
    expect(useVaultStore.getState().entries.map(e => e.accountName).sort()).toEqual(["alice@example.com", "bob"]);
  });

  it("adds nothing when the preview is cancelled", async () => {
    const { user, onClose } = await openPasteMode();
    await submit(user, MIGRATION);

    await user.click(await screen.findByRole("button", { name: "Cancel" }));

    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(upsertEntry).not.toHaveBeenCalled();
    expect(useVaultStore.getState().entries).toHaveLength(0);
  });

  it("reports a damaged code and opens no preview", async () => {
    const { user, onAdd } = await openPasteMode();

    await submit(user, "otpauth-migration://offline?data=%%%not-base64");

    expect(screen.queryByText(/entries found/)).not.toBeInTheDocument();
    expect(onAdd).not.toHaveBeenCalled();
    expect(await screen.findByText(/./, { selector: "p.text-destructive" })).toBeInTheDocument();
  });

  it("still adds a single otpauth:// account directly", async () => {
    const { user, onAdd, onClose } = await openPasteMode();

    await submit(user, "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub");

    expect(onAdd).toHaveBeenCalledWith(expect.objectContaining({ issuer: "GitHub", accountName: "alice" }));
    expect(onClose).toHaveBeenCalled();
    expect(screen.queryByText(/entries found/)).not.toBeInTheDocument();
  });
});

describe("a refused code from an image", () => {
  it("says why", async () => {
    vi.mocked(jsQR).mockReturnValue({ data: "otpauth://totp/a?secret=ABC1-08" } as ReturnType<typeof jsQR>);
    vi.stubGlobal("Image", class {
      width = 1; height = 1; onload?: () => void;
      set src(_: string) { setTimeout(() => this.onload?.()); }
    });
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({
      drawImage: () => {}, getImageData: () => ({ data: new Uint8ClampedArray(4), width: 1, height: 1 }),
    } as unknown as ReturnType<HTMLCanvasElement["getContext"]>);
    Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL: () => {} });
    const user = userEvent.setup();
    render(<AddAccountDialog open onClose={vi.fn()} onAdd={vi.fn()} />);
    await user.click(screen.getByRole("button", { name: "From Image" }));

    await user.upload(document.querySelector<HTMLInputElement>('input[type="file"]')!, new File(["x"], "qr.png", { type: "image/png" }));

    expect(await screen.findByText(/not valid Base32/)).toBeInTheDocument();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });
});
