import { Outlet, useNavigate, useRouterState } from "@tanstack/react-router";
import { ThemeProvider } from "@/components/theme-provider";
import { useInactivityLock } from "@/hooks/use-inactivity-lock";
import { useShutdownOnClose } from "@/hooks/use-shutdown-on-close";
import { useAuthStore } from "@/stores/useAuthStore";
import { useSettingsStore } from "@/stores/useSettingsStore";
import { useVaultStore } from "@/stores/useVaultStore";

export function RootLayout() {
  const path = useRouterState({ select: (s) => s.location.pathname });
  useShutdownOnClose();

  // Auto-lock lives here so that it covers every page an open vault can be left on. 0 ms means "Never".
  const navigate = useNavigate();
  const isUnlocked = useVaultStore((s) => s.isUnlocked);
  // Not while a password reset is forced: that screen signs out when idle, which locking first would cut short.
  const resetForced = useAuthStore((s) => s.passwordResetRequired);
  const lockTimeoutMs = useSettingsStore((s) => s.lockTimeoutMs);
  useInactivityLock(
    () => {
      useVaultStore.getState().lock();
      void navigate({ to: "/login" });
    },
    lockTimeoutMs,
    isUnlocked && !resetForced && lockTimeoutMs > 0,
  );

  return (
    <ThemeProvider defaultTheme="system">
      <div key={path} className="page-transition">
        <Outlet />
      </div>
    </ThemeProvider>
  );
}
