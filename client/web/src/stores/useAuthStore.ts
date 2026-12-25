import { create } from "zustand";
import { persist, createJSONStorage } from "zustand/middleware";

interface AuthState {
  isAuthenticated: boolean;
  userId: string | null;
  email: string | null;
  deviceId: string | null;
  deviceStatus: string | null;
  role: string | null;
  isAdmin: boolean;
  /** Account recovery would fail until the recovery codes are regenerated or the password is changed. */
  recoveryOutdated: boolean;
  /** An administrator requires a new password; the server refuses the vault until there is one. */
  passwordResetRequired: boolean;
}

interface AuthActions {
  login: (
    state: Omit<AuthState, "isAuthenticated" | "isAdmin" | "recoveryOutdated" | "passwordResetRequired">
      & Partial<Pick<AuthState, "recoveryOutdated" | "passwordResetRequired">>,
  ) => void;
  recoveryRenewed: () => void;
  requirePasswordReset: () => void;
  passwordResetDone: () => void;
  logout: () => void;
}

interface AuthStore extends AuthState, AuthActions {}

const initialState: AuthState = {
  isAuthenticated: false,
  userId: null,
  email: null,
  deviceId: null,
  deviceStatus: null,
  role: null,
  isAdmin: false,
  recoveryOutdated: false,
  passwordResetRequired: false,
};

export const useAuthStore = create<AuthStore>()(
  persist(
    (set) => ({
      ...initialState,
      login: (state) =>
        set({
          isAuthenticated: true,
          isAdmin: state.role === "Admin",
          ...state,
          recoveryOutdated: state.recoveryOutdated ?? false,
          passwordResetRequired: state.passwordResetRequired ?? false,
        }),
      recoveryRenewed: () => set({ recoveryOutdated: false }),
      requirePasswordReset: () => set({ passwordResetRequired: true }),
      passwordResetDone: () => set({ passwordResetRequired: false }),
      logout: () => set(initialState),
    }),
    {
      name: "pstotp-auth",
      storage: createJSONStorage(() => localStorage),
      partialize: (state) => ({
        userId: state.userId,
        email: state.email,
        deviceId: state.deviceId,
        role: state.role,
      }),
    },
  ),
);
