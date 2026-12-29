import { beforeEach, describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { tryParse2Fas, tryParseAegis, tryParseGoogleAuthMigration } from "@/features/vault/utils/external-imports";
import { partitionImport, type SkippedEntry } from "@/features/vault/utils/entry-validation";
import { ImportExport } from "@/features/settings/components/import-export";
import { useVaultStore } from "@/stores/useVaultStore";

const SECRET = "JBSWY3DPEHPK3PXP";

/** A migration link for one account: secret "hello", the given name, algorithm and type (2 = TOTP). */
function migration(name: string, algorithm = 1, type = 2): string {
  const text = (s: string) => [...new TextEncoder().encode(s)];
  const otp = [0x0a, 5, ...text("hello"), 0x12, name.length, ...text(name), 0x20, algorithm, 0x30, type];
  const data = btoa(String.fromCharCode(0x0a, otp.length, ...otp));
  return `otpauth-migration://offline?data=${encodeURIComponent(data)}`;
}

describe("accounts that would give wrong codes", () => {
  it("leaves out 2FAS tokens that are not TOTP, and says which", () => {
    const skipped: SkippedEntry[] = [];
    const parsed = tryParse2Fas({
      schemaVersion: 4,
      services: [
        { name: "Game", secret: SECRET, otp: { tokenType: "STEAM" } },
        { name: "Bank", secret: SECRET, otp: { tokenType: "HOTP", account: "bob" } },
        { name: "Mail", secret: SECRET, otp: { tokenType: "TOTP" } },
        { name: "Old", secret: SECRET },
      ],
    }, skipped);

    expect(parsed?.map(e => e.issuer)).toEqual(["Mail", "Old"]);
    expect(skipped).toEqual([
      { name: "Game", reason: "STEAM accounts are not supported" },
      { name: "Bank / bob", reason: "HOTP accounts are not supported" },
    ]);
  });

  it("reports an Aegis file that holds only other token types", () => {
    const skipped: SkippedEntry[] = [];
    const parsed = tryParseAegis({
      header: {},
      db: { entries: [{ type: "steam", issuer: "Game", name: "bob", info: { secret: SECRET } }] },
    }, skipped);

    expect(parsed).toEqual([]);
    expect(skipped).toEqual([{ name: "Game / bob", reason: "STEAM accounts are not supported" }]);
  });

  it("reports Aegis and 2FAS accounts that have no secret", () => {
    const aegis = tryParseAegis({ header: {}, db: { entries: [{ type: "totp", issuer: "Mail", name: "bob" }] } });
    const twoFas = tryParse2Fas({ schemaVersion: 4, services: [{ name: "Bank", otp: { account: "bob" } }] });

    expect(partitionImport(aegis!).skipped).toEqual([{ name: "Mail / bob", reason: "Secret key is required" }]);
    expect(partitionImport(twoFas!).skipped).toEqual([{ name: "Bank / bob", reason: "Secret key is required" }]);
  });

  it("names a left-out 2FAS account by its issuer, as an imported one", () => {
    const skipped: SkippedEntry[] = [];
    tryParse2Fas({
      schemaVersion: 4,
      services: [{ name: "My game", secret: SECRET, otp: { tokenType: "STEAM", issuer: "Steam" } }],
    }, skipped);

    expect(skipped[0].name).toBe("Steam");
  });

  it("reports HOTP accounts of a Google export", () => {
    const skipped: SkippedEntry[] = [];
    expect(tryParseGoogleAuthMigration(migration("counter", 1, 1), skipped)).toEqual([]);
    expect(skipped).toEqual([{ name: "counter", reason: "HOTP accounts are not supported" }]);
  });

  it("does not turn an MD5 account of a Google export into SHA1", () => {
    const { valid, skipped } = partitionImport(tryParseGoogleAuthMigration(migration("old", 4))!);

    expect(valid).toEqual([]);
    expect(skipped[0].reason).toBe("Unsupported algorithm: MD5");
  });

  it("does not turn an unknown Google algorithm into SHA1", () => {
    const { valid, skipped } = partitionImport(tryParseGoogleAuthMigration(migration("new", 9))!);

    expect(valid).toEqual([]);
    expect(skipped[0].reason).toBe("Unsupported algorithm: number 9");
  });
});

describe("a file with several links", () => {
  beforeEach(() => useVaultStore.getState().unlock([]));

  async function importText(text: string) {
    const user = userEvent.setup();
    render(<ImportExport />);
    await user.upload(document.querySelector<HTMLInputElement>('input[type="file"]')!,
      new File([text], "export.txt", { type: "text/plain" }));
  }

  it("imports every Google export link, with the other links", async () => {
    await importText([migration("first"), migration("second"), `otpauth://totp/third?secret=${SECRET}`].join("\r\n"));

    expect(await screen.findByText(/3 entries found/)).toBeInTheDocument();
  });

  it("keeps the good links when one is damaged", async () => {
    await importText([migration("first"), "otpauth-migration://offline?data=%%%"].join("\n"));

    expect(await screen.findByText(/1 entries found/)).toBeInTheDocument();
    expect(screen.getByText(/Link 2:/)).toBeInTheDocument();
  });

  it("reports a migration link that has no data", async () => {
    await importText([migration("first"), "otpauth-migration://offline"].join("\n"));

    expect(await screen.findByText(/1 entries found/)).toBeInTheDocument();
    expect(screen.getByText("Link 2: Damaged Google Authenticator link")).toBeInTheDocument();
  });

  it("says which lines are not links", async () => {
    await importText([`otpauth://totp/first?secret=${SECRET}`, "", "otpauht://typo"].join("\n"));

    expect(await screen.findByText(/1 entries found/)).toBeInTheDocument();
    expect(screen.getByText("Link 2: Not an otpauth link")).toBeInTheDocument();
  });
});

describe("numbers in other apps' files", () => {
  const aegis = (info: object) => ({
    header: {}, db: { entries: [{ type: "totp", issuer: "Mail", name: "bob", info: { secret: SECRET, ...info } }] },
  });
  const twoFas = (otp: object) => ({ schemaVersion: 4, services: [{ name: "Mail", secret: SECRET, otp }] });

  it("refuses one that is no number, instead of using the default", () => {
    expect(partitionImport(tryParseAegis(aegis({ digits: "abc" }))!).skipped[0].reason)
      .toBe("Digits must be between 4 and 10");
    expect(partitionImport(tryParse2Fas(twoFas({ period: "30s" }))!).skipped[0].reason)
      .toBe("Period must be between 1 and 86400 seconds");
  });

  it("reads one written as text", () => {
    expect(partitionImport(tryParseAegis(aegis({ digits: "8", period: "60" }))!).valid[0])
      .toMatchObject({ digits: 8, period: 60 });
  });
});
