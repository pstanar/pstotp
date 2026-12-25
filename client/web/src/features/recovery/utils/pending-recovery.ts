const STORAGE_KEY = "pstotp:pending-recovery";

/**
 * A recovery that was started and waits out the server's hold period. It is kept so that closing the page does not
 * lose it. Nothing in it is a password or a recovery code; the password is asked for again.
 */
export interface PendingRecovery {
  sessionId: string;
  email: string;
  /** When the server will release the recovery material (ISO 8601). */
  releaseAt: string;
}

export function loadPendingRecovery(): PendingRecovery | null {
  try {
    const { sessionId, email, releaseAt } = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}");
    if (typeof sessionId !== "string" || typeof email !== "string" || typeof releaseAt !== "string") return null;
    return { sessionId, email, releaseAt };
  } catch {
    return null;
  }
}

export function savePendingRecovery(recovery: PendingRecovery) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(recovery));
  } catch {
    // Storage is full or blocked. The recovery can still be continued with the code that started it.
  }
}

/** Forgets the given recovery. Another tab may have continued it under a new ID; that one stays. */
export function clearPendingRecovery(sessionId: string) {
  if (loadPendingRecovery()?.sessionId !== sessionId) return;
  try {
    localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Storage is blocked, so nothing was saved either.
  }
}
