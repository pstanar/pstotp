import { describe, it, expect } from "vitest";
import { buildCandidates, copyName, makeUniqueName, overwritten } from "@/features/vault/utils/import-candidates";
import type { VaultEntry, VaultEntryPlaintext } from "@/types/vault-types";

const SECRET = "JBSWY3DPEHPK3PXP";
const OTHER = "MFRGGZDFMZTWQ2LK";

const imported = (issuer: string, accountName: string, secret = SECRET): VaultEntryPlaintext => ({
  issuer, accountName, secret, algorithm: "SHA1", digits: 6, period: 30,
});

const existing = (issuer: string, accountName: string, secret = SECRET): VaultEntry => ({
  ...imported(issuer, accountName, secret), id: crypto.randomUUID(), version: 1,
});

const actions = (rows: VaultEntryPlaintext[], vault: VaultEntry[]) => buildCandidates(rows, vault).map(c => c.action);

describe("buildCandidates", () => {
  it("skips what the vault already has and adds what is new", () => {
    const vault = [existing("GitHub", "alice")];
    const [dup, fresh] = buildCandidates([imported("GitHub", "alice"), imported("GitHub", "bob")], vault);

    expect(dup.existingMatch).toBe(vault[0]);
    expect(dup.action).toBe("skip");
    expect(fresh.existingMatch).toBeNull();
    expect(fresh.action).toBe("add");
  });

  it("matches issuer and account ignoring case, and the secret however it is written", () => {
    const vault = [existing("GitHub", "Alice@Example.com")];
    const [c] = buildCandidates([imported("github", "alice@example.com", "jbsw y3dp-ehpk 3pxp===")], vault);

    expect(c.existingMatch).toBe(vault[0]);
    expect(c.action).toBe("skip");
  });

  it("treats the same account under another issuer as new", () => {
    const [c] = buildCandidates([imported("GitLab", "alice")], [existing("GitHub", "alice")]);

    expect(c.existingMatch).toBeNull();
  });

  it("adds a copy when the account has another secret, instead of replacing it", () => {
    const [c] = buildCandidates([imported("GitHub", "alice", OTHER)], [existing("GitHub", "alice")]);

    expect(c.existingMatch).not.toBeNull();
    expect(c.action).toBe("add");
  });

  it.each([{ algorithm: "SHA256" }, { digits: 8 }, { period: 60 }])("adds a copy when the codes differ by %o", (change) => {
    expect(actions([{ ...imported("GitHub", "alice"), ...change }], [existing("GitHub", "alice")])).toEqual(["add"]);
  });

  it("matches two accounts with one label each to their own secret", () => {
    const vault = [existing("Unknown", "", SECRET), existing("Unknown", "", OTHER)];
    const candidates = buildCandidates([imported("Unknown", "", OTHER), imported("Unknown", "", SECRET)], vault);

    expect(candidates.map(c => c.existingMatch)).toEqual([vault[1], vault[0]]);
    expect(candidates.map(c => c.action)).toEqual(["skip", "skip"]);
  });

  it("matches each vault entry at most once, the one with the same secret first", () => {
    const vault = [existing("GitHub", "alice")];
    const candidates = buildCandidates([imported("GitHub", "alice", OTHER), imported("GitHub", "alice")], vault);

    expect(candidates.map(c => c.existingMatch)).toEqual([null, vault[0]]);
    expect(candidates.map(c => c.action)).toEqual(["add", "skip"]);
  });

  it("recognises the copy an earlier import added", () => {
    const vault = [existing("GitHub", "alice"), existing("GitHub", "alice (2)", OTHER)];
    const candidates = buildCandidates([imported("GitHub", "alice", OTHER)], vault);

    expect(candidates[0].existingMatch).toBe(vault[1]);
    expect(candidates[0].action).toBe("skip");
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

describe("copyName", () => {
  it("numbers an added account whose name the vault had before the import", () => {
    const vault = [existing("GitHub", "alice")];

    expect(copyName(imported("GitHub", "alice"), vault, vault)).toBe("alice (2)");
  });

  it("leaves two accounts of the file with one label as they are", () => {
    const added = [existing("GitHub", "alice")];

    expect(copyName(imported("GitHub", "alice", OTHER), [], added)).toBe("alice");
  });
});

describe("overwritten", () => {
  it("leaves a numbered copy its name", () => {
    const match = existing("GitHub", "alice (2)");

    expect(overwritten(match, imported("GitHub", "alice")).accountName).toBe("alice (2)");
  });

  it("keeps the icon when the imported account has none", () => {
    const match = { ...existing("GitHub", "alice"), icon: "data:image/png;base64,AA==" };

    expect(overwritten(match, imported("GitHub", "alice", OTHER))).toMatchObject({ icon: match.icon, secret: OTHER });
  });
});
