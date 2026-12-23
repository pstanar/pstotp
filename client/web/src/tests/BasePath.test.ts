import { afterEach, describe, expect, it, vi } from "vitest";

async function basePathFor(content: string): Promise<string> {
  document.head.innerHTML = `<meta name="pstotp-base" content="${content}">`;
  vi.resetModules();
  return (await import("@/lib/base-path")).basePath;
}

describe("base path", () => {
  afterEach(() => {
    document.head.innerHTML = "";
  });

  it("is read from the meta tag the server fills in", async () => {
    expect(await basePathFor("/totp")).toBe("/totp");
  });

  it("is the root when nothing filled the placeholder in", async () => {
    expect(await basePathFor("__BASE_PATH__")).toBe("");
  });
});
