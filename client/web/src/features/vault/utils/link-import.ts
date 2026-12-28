import { tryParseGoogleAuthMigration } from "./external-imports";
import { parseOtpauthUri } from "./totp";
import type { SkippedEntry } from "./entry-validation";
import type { VaultEntryPlaintext } from "@/types/vault-types";

/**
 * Reads a text file of links, one per line: otpauth:// accounts and Google Authenticator otpauth-migration:// exports.
 * A line that can't be used is reported by its number (blank lines are not counted), and the rest are still read.
 */
export function parseLinks(content: string): { parsed: VaultEntryPlaintext[]; rejected: SkippedEntry[] } {
  const parsed: VaultEntryPlaintext[] = [];
  const rejected: SkippedEntry[] = [];
  const lines = content.split(/[\r\n]+/).map((line) => line.trim()).filter(Boolean);
  const damaged = "Damaged Google Authenticator link";
  lines.forEach((line, i) => {
    const reject = (reason: string) => rejected.push({ name: `Link ${i + 1}`, reason });
    if (line.startsWith("otpauth-migration://")) {
      try {
        const found = tryParseGoogleAuthMigration(line, rejected);
        if (found) parsed.push(...found);
        else reject(damaged);
      } catch {
        reject(damaged);
      }
    } else if (line.startsWith("otpauth://")) {
      try {
        parsed.push(parseOtpauthUri(line));
      } catch (err) {
        reject(err instanceof Error ? err.message : "Invalid URI");
      }
    } else {
      reject("Not an otpauth link");
    }
  });
  return { parsed, rejected };
}
