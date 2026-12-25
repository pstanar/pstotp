import { createFileRoute, Outlet, redirect } from "@tanstack/react-router";
import { useAuthStore } from "@/stores/useAuthStore";
import { PasswordResetGate } from "@/features/auth/components/password-reset-gate";

export const Route = createFileRoute("/_authenticated")({
  beforeLoad: () => {
    const { isAuthenticated } = useAuthStore.getState();
    if (!isAuthenticated) {
      throw redirect({ to: "/login" });
    }
  },
  component: () => (
    <div className="min-h-screen bg-background">
      <PasswordResetGate>
        <Outlet />
      </PasswordResetGate>
    </div>
  ),
});
