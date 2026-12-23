import { Link } from "@tanstack/react-router";
import { useAuthStore } from "@/stores/useAuthStore";

/** Shown while account recovery would fail, because the password changed without updating it. */
export function RecoveryOutdatedNotice() {
  const recoveryOutdated = useAuthStore((s) => s.recoveryOutdated);
  if (!recoveryOutdated) return null;

  return (
    <div role="alert" className="mb-4 rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-700 dark:text-amber-400">
      Your recovery codes no longer work, because your password was reset or changed after they were made. Without
      new ones you could lose your vault if you lose your devices.{" "}
      <Link to="/settings" className="font-medium underline">Regenerate them in Settings</Link>
    </div>
  );
}
