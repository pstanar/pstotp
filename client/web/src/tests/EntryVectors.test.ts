import { describe, expect, it } from "vitest";
import { validatedEntry } from "@/features/vault/utils/entry-validation";
import cases from "./vectors/entry-vectors.json";

/** The rules for an account, however it arrives. Android's EntryVectorsTest runs the same file. */
describe("entry vectors", () => {
  it.each(cases)("$name", ({ entry, valid, error }) => {
    if (valid) expect(validatedEntry(entry)).toMatchObject(valid);
    else expect(() => validatedEntry(entry)).toThrow(new Error(error));
  });
});
