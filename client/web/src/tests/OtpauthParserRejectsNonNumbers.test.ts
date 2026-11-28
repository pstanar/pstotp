import { describe, it, expect } from "vitest";
import { parseOtpauthUri } from "@/features/vault/utils/totp";

const uri = (query: string) => `otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example${query}`;

/**
 * `parseInt` gives NaN for "abc", and every comparison with NaN is false, so `digits < 4 || digits > 10` and
 * `period <= 0` both let it through: such a URI used to be accepted and produce an entry with NaN digits/period.
 */
describe("parseOtpauthUri with non-numeric digits and period", () => {
  it("rejects digits that are not a number", () => {
    expect(() => parseOtpauthUri(uri("&digits=abc"))).toThrow(/digits/i);
  });

  it("rejects a period that is not a number", () => {
    expect(() => parseOtpauthUri(uri("&period=x"))).toThrow(/period/i);
  });

  it("rejects both at once, as in the original report", () => {
    expect(() => parseOtpauthUri("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=abc&period=x")).toThrow();
  });

  it("rejects numbers with trailing junk, decimals and empty values", () => {
    expect(() => parseOtpauthUri(uri("&period=30abc"))).toThrow(/period/i);
    expect(() => parseOtpauthUri(uri("&digits=6.5"))).toThrow(/digits/i);
    expect(() => parseOtpauthUri(uri("&period="))).toThrow(/period/i);
    expect(() => parseOtpauthUri(uri("&digits=-6"))).toThrow(/digits/i);
  });

  it("still defaults when the parameters are absent, and accepts valid ones", () => {
    const defaults = parseOtpauthUri(uri(""));
    expect(defaults.digits).toBe(6);
    expect(defaults.period).toBe(30);

    const custom = parseOtpauthUri(uri("&digits=8&period=60"));
    expect(custom.digits).toBe(8);
    expect(custom.period).toBe(60);
  });

  it("never returns NaN", () => {
    for (const query of ["&digits=abc", "&period=x", "&digits=&period=", "&digits=1e1"]) {
      let result: { digits: number; period: number } | null = null;
      try {
        result = parseOtpauthUri(uri(query));
      } catch {
        // rejected: fine
      }
      if (result) {
        expect(Number.isNaN(result.digits)).toBe(false);
        expect(Number.isNaN(result.period)).toBe(false);
      }
    }
  });
});
