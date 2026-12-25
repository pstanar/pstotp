import { useNavigate } from "@tanstack/react-router";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import { apiClient } from "@/lib/api-client";

/** Ends the session on the server and on this device, and goes to the sign-in page. */
export function useSignOut() {
  const navigate = useNavigate();
  return async () => {
    await apiClient.logout();
    useVaultStore.getState().lock();
    useAuthStore.getState().logout();
    void navigate({ to: "/login" });
  };
}
