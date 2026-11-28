import { describe, it, expect } from "vitest";
import { parseOtpauthUri } from "@/features/vault/utils/totp";
import { buildOtpauthUri, otpauthLabel } from "@/features/vault/utils/otpauth-uri";

const entry = (issuer: string, accountName: string) => ({
  issuer, accountName, secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30,
});

/**
 * An account with a colon and no issuer used to be read back split in two ("a:b" became issuer "a", account "b"),
 * because the URI had no issuer parameter to anchor on. It is now written with an empty issuer in front.
 */
describe("export -> import of an account with a colon and no issuer", () => {
  it("is written with an empty issuer in front of the label", () => {
    expect(otpauthLabel(entry("", "a:b"))).toBe(":a:b");
    expect(buildOtpauthUri(entry("", "a:b"))).toContain("/totp/%3Aa%3Ab?");
  });

  it("round-trips through the real exporter and parser", () => {
    for (const account of ["a:b", "bob: work", "a:b:c", "https://example.com:8080", "trailing:", "x:"]) {
      const parsed = parseOtpauthUri(buildOtpauthUri(entry("", account)));
      expect(parsed.issuer, account).toBe("");
      expect(parsed.accountName, account).toBe(account);
    }
  });

  it("leaves every other label as it was", () => {
    expect(otpauthLabel(entry("", "alice"))).toBe("alice");
    expect(otpauthLabel(entry("Corp", "bob: work"))).toBe("bob: work");
    expect(otpauthLabel(entry("Corp", ""))).toBe("Corp");
    expect(otpauthLabel(entry("", ""))).toBe("Account");
  });

  it("still round-trips an issuer with a colon-bearing account", () => {
    const parsed = parseOtpauthUri(buildOtpauthUri(entry("Corp", "bob: work")));
    expect(parsed.issuer).toBe("Corp");
    expect(parsed.accountName).toBe("bob: work");
  });
});
