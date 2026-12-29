import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mocks = vi.hoisted(() => ({
  get: vi.fn(), post: vi.fn(), keyPair: { current: null as CryptoKeyPair | null }, beforeCode: { current: async () => {} },
}));

vi.mock("@tanstack/react-router", () => ({
  Link: (props: { children: React.ReactNode }) => <a>{props.children}</a>,
  useNavigate: () => vi.fn(),
}));
// jsdom has no IndexedDB
vi.mock("@/lib/device-key-store", () => ({
  saveDeviceKeyPair: async () => {},
  loadDeviceKeyPair: async () => mocks.keyPair.current,
  getOrCreateLocalKeyPair: async () => mocks.keyPair.current,
}));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: async () => ({}) }));
vi.mock("@/lib/approval-code", async (orig) => {
  const real = await orig<typeof import("@/lib/approval-code")>();
  return {
    ...real,
    computeApprovalCode: async (email: string, key: string) => {
      const code = await real.computeApprovalCode(email, key);
      await mocks.beforeCode.current();
      return code;
    },
  };
});

import { LoginForm } from "@/features/auth/components/login-form";
import { DevicesPanel } from "@/features/devices/components/devices-panel";
import { computeApprovalCode, formatApprovalCode } from "@/lib/approval-code";
import { apiClient } from "@/lib/api-client";
import { exportEcdhPublicKey, generateEcdhKeyPair, generateVaultKey, toBase64, unpackEcdhDeviceEnvelope } from "@/lib/crypto";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import type { DeviceInfo, Envelope } from "@/types/api-types";
import { DEVICE_CHALLENGE } from "./device-challenge";

const EMAIL = "alice@example.com";
const ID = "686ae08b-5549-470e-bd01-054afcd89b85";
const KDF = { algorithm: "argon2id", memoryMb: 32, iterations: 2, parallelism: 1, salt: btoa("fedcba9876543210") };
const WRONG_CODE = "This code belongs to another device. Check it, or reject the request.";
const SLOW = { timeout: 20_000 };

let deviceKeys: CryptoKeyPair;
let publicKey: string;
let vaultKey: Uint8Array;

beforeEach(async () => {
  cleanup();
  localStorage.clear();
  mocks.get.mockReset();
  mocks.post.mockReset();
  mocks.beforeCode.current = async () => {};
  vi.spyOn(apiClient, "get").mockImplementation(mocks.get);
  vi.spyOn(apiClient, "post").mockImplementation(mocks.post);
  useAuthStore.getState().logout();
  deviceKeys = await generateEcdhKeyPair();
  publicKey = toBase64(await exportEcdhPublicKey(deviceKeys.publicKey));
  mocks.keyPair.current = deviceKeys;
});

describe("a device that waits for approval", { timeout: 60_000 }, () => {
  // Nothing the server answers may change the code: it could look for one that matches a key of its own.
  const pending = {
    userId: "another-user", email: "other@example.com", device: { deviceId: "d", status: "pending", persistentKeyAllowed: false },
  };
  const answer = () => mocks.post.mockImplementation(async (path: string) => ({
    "/auth/login": { loginSessionId: ID, challenge: { nonce: btoa("0123456789abcdef"), kdf: KDF }, deviceChallenge: DEVICE_CHALLENGE },
    "/auth/login/complete": pending,
    "/webauthn/assert/begin": { ceremonyId: ID, publicKeyOptions: {}, deviceChallenge: DEVICE_CHALLENGE },
    "/webauthn/assert/complete": pending,
  })[path]);

  it("shows its code after a password sign-in, for the email that was typed", async () => {
    answer();
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.type(screen.getByLabelText("Email"), EMAIL);
    await userEvent.type(screen.getByLabelText("Password"), "Account-Passw0rd");
    await userEvent.click(screen.getByRole("button", { name: "Sign In" }));

    const code = formatApprovalCode(await computeApprovalCode(EMAIL, publicKey));
    expect(await screen.findByText(code, {}, SLOW)).toBeInTheDocument();
    expect(screen.getByText("This device needs approval")).toBeInTheDocument();
    expect(useAuthStore.getState().email).toBe(EMAIL);
  });

  it("shows its code after a passkey sign-in", async () => {
    answer();
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.type(screen.getByLabelText("Email"), EMAIL);
    await userEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));

    const code = formatApprovalCode(await computeApprovalCode(EMAIL, publicKey));
    expect(await screen.findByText(code, {}, SLOW)).toBeInTheDocument();
    expect(useAuthStore.getState().email).toBe(EMAIL);
  });

  it("asks for the email if the passkey was used without one", async () => {
    answer();
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));
    await userEvent.type(await screen.findByLabelText("Your account's email", {}, SLOW), EMAIL);
    await userEvent.click(screen.getByRole("button", { name: "Show Code" }));

    const code = formatApprovalCode(await computeApprovalCode(EMAIL, publicKey));
    expect(await screen.findByText(code, {}, SLOW)).toBeInTheDocument();
  });

  it("can try again if the code can't be computed", async () => {
    answer();
    mocks.beforeCode.current = async () => { throw new Error("out of memory"); };
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.type(screen.getByLabelText("Email"), EMAIL);
    await userEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));
    expect(await screen.findByText("The code couldn't be computed.", {}, SLOW)).toBeInTheDocument();

    mocks.beforeCode.current = async () => {};
    await userEvent.click(screen.getByRole("button", { name: "Try Again" }));

    const code = formatApprovalCode(await computeApprovalCode(EMAIL, publicKey));
    expect(await screen.findByText(code, {}, SLOW)).toBeInTheDocument();
    expect(screen.queryByText("The code couldn't be computed.")).toBeNull();
  });
});

describe("approving a device", { timeout: 60_000 }, () => {
  const device = (key: string, id = "phone"): DeviceInfo => ({
    deviceId: id, deviceName: `Name of ${id}`, platform: "android", status: "pending", approvalRequestId: id, devicePublicKey: key,
  });
  const sent = () => mocks.post.mock.calls.filter(([path]) => String(path).endsWith("/approve"));

  async function open(listed: DeviceInfo[], email = EMAIL) {
    vaultKey = generateVaultKey();
    useAuthStore.getState().login({ userId: "u", email, deviceId: "own", deviceStatus: "approved", role: null });
    useVaultStore.getState().setVaultKey(vaultKey);
    useVaultStore.getState().unlock([]);
    mocks.get.mockResolvedValue({ devices: listed });
    mocks.post.mockResolvedValue(undefined);
    render(<DevicesPanel />);
    await userEvent.click((await screen.findAllByRole("button", { name: "Approve" }))[0]);
  }
  async function enter(code: string) {
    await userEvent.type(await screen.findByLabelText("Enter the code shown on that device"), code);
    // The dialog comes before the list
    await userEvent.click(screen.getAllByRole("button", { name: "Approve" })[0]);
  }

  it("seals the vault key to the device whose code was entered", async () => {
    await open([device(publicKey)]);
    expect(sent()).toHaveLength(0);

    await enter((await computeApprovalCode(EMAIL, publicKey)).toLowerCase());

    await waitFor(() => expect(sent()).toHaveLength(1), SLOW);
    const [path, body] = sent()[0] as [string, { approvalAuth: unknown; deviceEnvelope: Envelope }];
    expect(path).toBe("/devices/phone/approve");
    expect(body.approvalAuth).toEqual({ type: "code" });
    const { ciphertext, nonce } = body.deviceEnvelope;
    expect(await unpackEcdhDeviceEnvelope(ciphertext, nonce, deviceKeys.privateKey)).toEqual(vaultKey);
    await waitFor(() => expect(screen.queryByLabelText("Enter the code shown on that device")).toBeNull());
  });

  it("can't approve a swapped key", async () => {
    const swapped = toBase64(await exportEcdhPublicKey((await generateEcdhKeyPair()).publicKey));
    await open([device(swapped)]);

    await enter(await computeApprovalCode(EMAIL, publicKey));

    expect(await screen.findByText(WRONG_CODE, {}, SLOW)).toBeInTheDocument();
    expect(sent()).toHaveLength(0);
  });

  it("sends nothing when the vault is locked while the code is checked", async () => {
    await open([device(publicKey)]);
    const code = await computeApprovalCode(EMAIL, publicKey);
    mocks.beforeCode.current = async () => useVaultStore.getState().lock();

    await enter(code);

    expect(await screen.findByText(/vault is locked/i, {}, SLOW)).toBeInTheDocument();
    expect(sent()).toHaveLength(0);
  });

  it("keeps the key it was opened with when the list is loaded again", async () => {
    await open([device(publicKey)]);
    const swapped = toBase64(await exportEcdhPublicKey((await generateEcdhKeyPair()).publicKey));
    mocks.get.mockResolvedValue({ devices: [device(swapped)] });
    await userEvent.click(screen.getByTitle("Refresh"));
    await waitFor(() => expect(mocks.get).toHaveBeenCalledTimes(2));

    await enter(await computeApprovalCode(EMAIL, publicKey));

    await waitFor(() => expect(sent()).toHaveLength(1), SLOW);
    const { ciphertext, nonce } = (sent()[0][1] as { deviceEnvelope: Envelope }).deviceEnvelope;
    expect(await unpackEcdhDeviceEnvelope(ciphertext, nonce, deviceKeys.privateKey)).toEqual(vaultKey);
  });

  it("can't be closed while the code is checked, since the approval would go on", async () => {
    await open([device(publicKey)]);
    const code = await computeApprovalCode(EMAIL, publicKey);
    let goOn = () => {};
    const held = new Promise<void>((resolve) => { goOn = resolve; });
    mocks.beforeCode.current = () => held;

    await enter(code);
    expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
    await userEvent.keyboard("{Escape}");
    expect(screen.getByLabelText("Enter the code shown on that device")).toBeInTheDocument();

    goOn();
    await waitFor(() => expect(sent()).toHaveLength(1), SLOW);
  });

  it("refuses a device whose name gives its code", async () => {
    const code = await computeApprovalCode(EMAIL, publicKey);
    await open([{ ...device(publicKey), deviceName: `Chrome on Windows (code ${formatApprovalCode(code)})` }]);

    await enter(code);

    expect(await screen.findByText(/^The name of this device contains its code/, {}, SLOW)).toBeInTheDocument();
    expect(sent()).toHaveLength(0);
  });

  it("asks for the email if this browser signed in without typing one", async () => {
    await open([device(publicKey)], "");
    await userEvent.type(await screen.findByLabelText("Your account's email"), EMAIL);

    await enter(await computeApprovalCode(EMAIL, publicKey));

    await waitFor(() => expect(sent()).toHaveLength(1), SLOW);
  });
});
