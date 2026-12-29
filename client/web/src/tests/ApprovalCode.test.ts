import { describe, expect, it } from "vitest";
import { computeApprovalCode, containsApprovalCode, encodeApprovalCode, formatApprovalCode, normalizeApprovalCode } from "@/lib/approval-code";
import vectors from "./vectors/device-identity-vectors.json";

const [first, otherKey] = vectors.approvalCodes;

describe("approval code", { timeout: 30_000 }, () => {
  it.each(vectors.approvalCodes)("matches the shared vector $code", async (v) => {
    expect(await computeApprovalCode(v.email, v.devicePublicKey)).toBe(v.code);
  });

  it("ignores the case of the email and the spaces around it", async () => {
    expect(await computeApprovalCode(" Alice@Example.com ", first.devicePublicKey)).toBe(first.code);
  });

  it("depends on the email and the key", async () => {
    expect(await computeApprovalCode("bob@example.com", first.devicePublicKey)).not.toBe(first.code);
    expect(otherKey.code).not.toBe(first.code);
  });

  it("depends on the key's bytes, not on how its base64 is written", async () => {
    // The last digit before the padding has two unused bits.
    const digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const last = first.devicePublicKey.length - 2;
    const unusual = first.devicePublicKey.slice(0, last)
      + digits[digits.indexOf(first.devicePublicKey[last]) + 1] + "=";
    expect(atob(unusual)).toBe(atob(first.devicePublicKey));

    expect(await computeApprovalCode(first.email, unusual)).toBe(first.code);
  });

  it("encodes the first 40 bits", () => {
    expect(encodeApprovalCode(new Uint8Array(32))).toBe("00000000");
    expect(encodeApprovalCode(new Uint8Array(32).fill(0xff))).toBe("ZZZZZZZZ");
  });

  it.each(["Chrome (code 7K3F-Q2MX)", "7k3f q2mx", "x7.K_3/F:Q2MXx", "\uFF17K3FQ2MX"])("is found in the name %s", (name) => {
    expect(containsApprovalCode(name, "7K3FQ2MX")).toBe(true);
  });

  it("is not found in other names", () => {
    expect(containsApprovalCode("Edge on Windows", "7K3FQ2MX")).toBe(false);
    expect(containsApprovalCode("7K3F-Q2M", "7K3FQ2MX")).toBe(false);
  });

  it("is shown in two groups, and read however it is typed", () => {
    expect(formatApprovalCode("7K3FQ2MX")).toBe("7K3F-Q2MX");
    expect(normalizeApprovalCode(" 7k3f-q2mx ")).toBe("7K3FQ2MX");
    expect(normalizeApprovalCode("oO iI-lL")).toBe("001111");
  });
});
