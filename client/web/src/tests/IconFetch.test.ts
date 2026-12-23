import { afterEach, expect, it, vi } from "vitest";
import { downloadIconAsDataUrl } from "@/lib/icon-fetch";

afterEach(() => vi.unstubAllGlobals());

it("downloads an icon only through the server, as the Content-Security-Policy requires", async () => {
  const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 502 }));
  vi.stubGlobal("fetch", fetchMock);

  expect(await downloadIconAsDataUrl("https://example.com/a.png")).toBeNull();

  expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
    expect.stringMatching(/\/icon-proxy\?url=https%3A%2F%2Fexample\.com%2Fa\.png$/),
  ]);
});
