import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { deleteEntry } from "@/features/vault/api/vault-api";
import { fetchAndDecryptVault } from "@/features/auth/utils/vault-unlock";
import { useToast } from "@/hooks/use-toast";
import { useVaultStore } from "@/stores/useVaultStore";

/** Shown while the server holds entries that the vault key does not open. Lets the user delete them. */
export function UnreadableEntriesNotice() {
  const unreadableIds = useVaultStore((s) => s.unreadableIds);
  const vaultKey = useVaultStore((s) => s.vaultKey);
  const removeEntry = useVaultStore((s) => s.removeEntry);
  const { toast } = useToast();
  const [confirming, setConfirming] = useState(false);
  const [deleting, setDeleting] = useState(false);

  if (unreadableIds.length === 0 || !vaultKey) return null;
  const count = unreadableIds.length === 1 ? "1 account" : `${unreadableIds.length} accounts`;

  const handleDelete = async () => {
    setDeleting(true);
    try {
      // Another device may have repaired an entry since this list was made.
      const { unreadableIds: stillUnreadable } = await fetchAndDecryptVault(vaultKey);
      for (const id of unreadableIds) {
        if (stillUnreadable.includes(id)) await deleteEntry(id);
        removeEntry(id);
      }
    } catch {
      toast("Failed to delete the unreadable accounts", "error");
    } finally {
      setDeleting(false);
      setConfirming(false);
    }
  };

  return (
    <>
      <div role="alert" className="mb-4 rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-700 dark:text-amber-400">
        {count} in your vault can&rsquo;t be opened with your vault key, so {unreadableIds.length === 1 ? "it isn\u2019t" : "they aren\u2019t"}{" "}
        shown here. The rest of your vault is not affected.{" "}
        <button type="button" className="font-medium underline" onClick={() => setConfirming(true)}>Delete&hellip;</button>
      </div>
      <Dialog open={confirming} onClose={() => setConfirming(false)} title={`Delete ${count}?`}>
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">
            This deletes them from the server and from all your devices. First compare your accounts with your other
            devices or the file you imported them from, and save the secret key of any that is missing here.
          </p>
          <div className="flex justify-end gap-3 pt-2">
            <Button variant="secondary" disabled={deleting} onClick={() => setConfirming(false)}>Cancel</Button>
            <Button variant="destructive" disabled={deleting} onClick={() => void handleDelete()}>
              {deleting ? "Deleting..." : "Delete"}
            </Button>
          </div>
        </div>
      </Dialog>
    </>
  );
}
