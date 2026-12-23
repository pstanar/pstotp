import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const { beginPasswordReset } = vi.hoisted(() => ({ beginPasswordReset: vi.fn() }));

vi.mock("@tanstack/react-router", () => ({
  Link: (props: { children: React.ReactNode }) => <a>{props.children}</a>,
  useNavigate: () => vi.fn(),
}));
vi.mock("@/features/auth/utils/device-info", () => ({
  getDeviceInfoWithKeyPair: async () => ({ device: {}, keyPair: {} }),
}));
vi.mock("@/features/auth/api/auth-api", () => ({
  beginPasswordReset,
  verifyPasswordResetCode: vi.fn(),
  completePasswordReset: vi.fn(),
}));

import { ForgotPasswordPage } from "@/features/auth/components/forgot-password-page";

async function requestCode(response: { codeSent: boolean; verificationCode?: string }) {
  beginPasswordReset.mockResolvedValue({ resetSessionId: "686ae08b-5549-470e-bd01-054afcd89b85", ...response });
  render(<ForgotPasswordPage />);
  await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
  await userEvent.click(screen.getByRole("button", { name: "Send Code" }));
  await screen.findByRole("button", { name: "Verify" });
}

describe("ForgotPasswordPage: where the code comes from", () => {
  beforeEach(cleanup);

  it("says it was emailed when the server sent it", async () => {
    await requestCode({ codeSent: true });
    expect(screen.getByText(/sent to a@example\.com/)).toBeInTheDocument();
    expect(screen.queryByText(/--show-reset-code/)).not.toBeInTheDocument();
  });

  it("points to the server command when no email was sent", async () => {
    await requestCode({ codeSent: false });
    expect(screen.queryByText(/sent to/)).not.toBeInTheDocument();
    expect(screen.getByText(/runs this server/)).toBeInTheDocument();
    expect(screen.getByText("--show-reset-code a@example.com")).toBeInTheDocument();
    expect(screen.getByText("686ae08b")).toBeInTheDocument();
  });

  it("shows the code when the server returned it", async () => {
    await requestCode({ codeSent: false, verificationCode: "123456" });
    expect(screen.getByText("123456")).toBeInTheDocument();
    expect(screen.queryByText(/sent to/)).not.toBeInTheDocument();
    expect(screen.queryByText(/--show-reset-code/)).not.toBeInTheDocument();
  });
});
