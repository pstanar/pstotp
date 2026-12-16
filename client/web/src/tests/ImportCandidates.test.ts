import { describe, it, expect } from "vitest";
import { buildCandidates, makeUniqueName } from "@/features/vault/utils/import-candidates";
import type { VaultEntry, VaultEntryPlaintext } from "@/types/vault-types";

const existing = (issuer: string, accountName: string, id = crypto.randomUUID()): VaultEntry => ({
  id, version: 1, issuer, accountName, secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30,
});

const imported = (issuer: string, accountName: string): VaultEntryPlaintext => ({
  issuer, accountName, secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30,
});

describe("buildCandidates", () => {
  it("adds what is new and overwrites what the vault already has", () => {
    const vault = [existing("GitHub", "alice")];
    const [dup, fresh] = buildCandidates([imported("GitHub", "alice"), imported("GitHub", "bob")], vault);

    expect(dup.existingMatch).toBe(vault[0]);
    expect(dup.action).toBe("overwrite");
    expect(fresh.existingMatch).toBeNull();
    expect(fresh.action).toBe("add");
  });

  it("matches issuer and account ignoring case", () => {
    const vault = [existing("GitHub", "Alice@Example.com")];
    const [c] = buildCandidates([imported("github", "alice@example.com")], vault);

    expect(c.existingMatch).toBe(vault[0]);
  });

  it("treats the same account under another issuer as new", () => {
    const [c] = buildCandidates([imported("GitLab", "alice")], [existing("GitHub", "alice")]);

    expect(c.existingMatch).toBeNull();
  });
});

describe("makeUniqueName", () => {
  it("keeps a name that is free for that issuer", () => {
    expect(makeUniqueName("alice", "GitHub", [existing("GitLab", "alice")])).toBe("alice");
  });

  it("numbers a name that is taken, skipping numbers that are taken too", () => {
    const vault = [existing("GitHub", "alice"), existing("GitHub", "alice (2)")];

    expect(makeUniqueName("alice", "GitHub", vault)).toBe("alice (3)");
  });
});
