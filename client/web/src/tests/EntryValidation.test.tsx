import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { generateTotp, generateTotpOrNull, parseOtpauthUri } from "@/features/vault/utils/totp";
import { partitionImport, validatedEntry, withEntryDefaults } from "@/features/vault/utils/entry-validation";
import { buildCandidates } from "@/features/vault/utils/import-candidates";
import { buildOtpauthUri } from "@/features/vault/utils/otpauth-uri";
import { decryptEntry, encryptEntry } from "@/features/vault/utils/vault-crypto";
import { AddAccountDialog } from "@/features/vault/components/add-account-dialog";
import { TotpCard } from "@/features/vault/components/totp-card";
import { TotpGridDetail } from "@/features/vault/components/totp-grid-detail";
import { TotpGridTile } from "@/features/vault/components/totp-grid-tile";
import { generateVaultKey } from "@/lib/crypto";
import type { VaultEntry, VaultEntryPlaintext } from "@/types/vault-types";

vi.mock("@/features/vault/hooks/use-qr-scanner", () => ({
  useQrScanner: () => ({ videoRef: { current: null }, canvasRef: { current: null }, scanning: false, stop: () => {} }),
}));

const good: VaultEntryPlaintext = {
  issuer: "GitHub", accountName: "alice", secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30,
};

const broken: [string, Partial<VaultEntryPlaintext>][] = [
  ["a secret that is not Base32", { secret: "ABC1-08" }],
  ["an empty secret", { secret: "" }],
  ["a secret too short for one byte", { secret: "A" }],
  ["a period of 0", { period: 0 }],
  ["a fractional period", { period: 30.5 }],
  ["0 digits", { digits: 0 }],
  ["11 digits", { digits: 11 }],
  ["an unknown algorithm", { algorithm: "MD5" }],
];

beforeEach(() => {
  // jsdom has no SVG layout, which the countdown ring asks for.
  Object.assign(SVGElement.prototype, { getBBox: () => ({ x: 0, y: 0, width: 0, height: 0 }) });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("code generation", () => {
  it.each(broken)("gives no code for %s", (_, change) => {
    const e = { ...good, ...change };
    expect(generateTotpOrNull(e.secret, e.algorithm, e.digits, e.period, 59)).toBeNull();
  });

  it("ignores dashes, spaces and padding in a secret, as Android does", () => {
    expect(generateTotp("jbsw-y3dp ehpk-3pxp==", "SHA1", 6, 30, 59))
      .toBe(generateTotp(good.secret, "SHA1", 6, 30, 59));
  });

  it("reads the algorithm name in any case", () => {
    expect(generateTotp(good.secret, "sha256", 6, 30, 59)).toBe(generateTotp(good.secret, "SHA256", 6, 30, 59));
  });
});

describe("checking a new entry", () => {
  it.each(broken)("rejects %s", (_, change) => {
    expect(() => validatedEntry({ ...good, ...change })).toThrow();
  });

  it.each([["3 digits", { digits: 3 }], ["a period over a day", { period: 86401 }]])("rejects %s", (_, change) => {
    expect(() => validatedEntry({ ...good, ...change })).toThrow();
  });

  it("stores the secret and algorithm in one form", () => {
    expect(validatedEntry({ ...good, secret: "jbsw-y3dp ehpk-3pxp==", algorithm: "sha256" }))
      .toEqual({ ...good, algorithm: "SHA256" });
  });

  it("fills what a file leaves out", () => {
    expect(validatedEntry({ secret: good.secret })).toEqual({ ...good, issuer: "", accountName: "" });
  });

  it("is applied to otpauth URIs", () => {
    expect(() => parseOtpauthUri("otpauth://totp/a?secret=ABC1-08")).toThrow(/base32/i);
  });

  it("keeps the good accounts of an import and names the rest", () => {
    const { valid, skipped } = partitionImport([good, { ...good, issuer: "Bad", secret: "0000" }, null]);

    expect(valid).toEqual([good]);
    expect(skipped.map(s => s.name)).toEqual(["Bad / alice", "An account"]);
    expect(skipped[0].reason).toMatch(/base32/i);
  });

  it("lets an entry without an issuer be matched against the vault", () => {
    const { valid } = partitionImport([{ accountName: "bob", secret: good.secret }]);
    expect(() => buildCandidates(valid, [{ ...good, id: "1", version: 1 }])).not.toThrow();
  });
});

describe("entries already in the vault", () => {
  it("get their missing fields filled when decrypted, and keep their wrong ones", () => {
    expect(withEntryDefaults({ secret: "ABC1-08", period: 0 }))
      .toEqual({ issuer: "", accountName: "", secret: "ABC1-08", algorithm: "SHA1", digits: 6, period: 0 });
  });

  it("go through that on decryption", async () => {
    const key = generateVaultKey();
    const payload = await encryptEntry(key, { secret: good.secret } as VaultEntryPlaintext, "id");

    expect((await decryptEntry(key, payload, "id")).issuer).toBe("");
  });

  const stored: VaultEntry = { ...good, secret: "ABC1-08", id: "e1", version: 1 };

  it("show an error on their card, where they can still be deleted", async () => {
    const user = userEvent.setup();
    const onDelete = vi.fn();
    render(<TotpCard entry={stored} onEdit={vi.fn()} onDelete={onDelete} />);

    expect(screen.getByText("Can't generate code")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Copy code" }));
    await user.click(screen.getByRole("button", { name: "More actions" }));
    await user.click(screen.getByRole("button", { name: /delete/i }));
    expect(onDelete).toHaveBeenCalled();
  });

  it("show an error in grid view", () => {
    render(<TotpGridDetail entry={{ ...stored, period: 0 }} />);

    expect(screen.getByText("Can't generate code")).toBeInTheDocument();
    expect(screen.queryByText(/expires in/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Copy code" })).not.toBeInTheDocument();
  });

  it("draw a grid tile even with a period of 0", () => {
    const { container } = render(
      <TotpGridTile entry={{ ...stored, period: 0 }} selected={false} onSelect={vi.fn()} onContextMenu={vi.fn()} />,
    );
    expect(container.innerHTML).not.toContain("NaN");
  });
});

describe("manual entry", () => {
  async function typeSecret(secret: string) {
    const user = userEvent.setup();
    const onAdd = vi.fn();
    render(<AddAccountDialog open onClose={vi.fn()} onAdd={onAdd} />);
    await user.click(screen.getByRole("button", { name: "Manual" }));
    await user.type(screen.getByLabelText("Secret Key"), secret);
    await user.click(screen.getByRole("button", { name: "Add" }));
    return onAdd;
  }

  it("refuses a secret that is not Base32", async () => {
    const onAdd = await typeSecret("ABC1-08");

    expect(onAdd).not.toHaveBeenCalled();
    expect(screen.getByText("Secret key is not valid Base32")).toBeInTheDocument();
  });

  it("saves a dashed secret without the dashes", async () => {
    const onAdd = await typeSecret("jbsw-y3dp-ehpk-3pxp");

    expect(onAdd).toHaveBeenCalledWith(expect.objectContaining({ secret: good.secret, issuer: "Unknown" }));
  });
});

describe("what older imports and other paths can hold", () => {
  it("reads digits and period stored as text", () => {
    const e = withEntryDefaults({ ...good, digits: "8", period: "60", algorithm: "" });
    expect(e).toMatchObject({ digits: 8, period: 60, algorithm: "SHA1" });
  });

  it("applies the longest period to links too", () => {
    expect(() => parseOtpauthUri(`otpauth://totp/a?secret=${good.secret}&period=86401`)).toThrow(/period/i);
  });

  it("writes a dashed secret into a link without the dashes", () => {
    expect(buildOtpauthUri({ ...good, secret: "jbsw-y3dp ehpk-3pxp" })).toContain(`secret=${good.secret}&`);
  });
});
