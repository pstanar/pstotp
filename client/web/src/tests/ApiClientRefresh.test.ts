import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, apiClient, refreshEndsSession } from "@/lib/api-client";
import { useAuthStore } from "@/stores/useAuthStore";

function respond(status: number): Response {
  return new Response(status === 204 ? null : "{}", { status, headers: { "content-type": "application/json" } });
}

/** A server whose protected endpoint says 401 and whose refresh endpoint answers [refreshStatus]. */
function mockServer(refreshStatus: number) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => (String(url).endsWith("/auth/refresh") ? respond(refreshStatus) : respond(401))),
  );
}

describe("a failed token refresh", () => {
  let logout: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    logout = vi.fn();
    vi.spyOn(useAuthStore, "getState").mockReturnValue({ logout } as unknown as ReturnType<typeof useAuthStore.getState>);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("ends the session when the server refuses the refresh token", async () => {
    mockServer(401);
    await expect(apiClient.get("/vault")).rejects.toMatchObject({ status: 401, message: "Session expired" });
    expect(logout).toHaveBeenCalledTimes(1);
  });

  it.each([429, 500, 502, 503])("keeps the session when the refresh answers HTTP %i", async (status) => {
    mockServer(status);
    const failure = await apiClient.get("/vault").catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(ApiError);
    expect((failure as ApiError).status).toBe(status);
    expect(logout).not.toHaveBeenCalled();
  });

  it("only a refusal of the token ends the session", () => {
    expect([400, 401, 403].every(refreshEndsSession)).toBe(true);
    expect([404, 408, 429, 500, 502, 503, 504].some(refreshEndsSession)).toBe(false);
  });
});
