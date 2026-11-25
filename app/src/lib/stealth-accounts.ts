import { config } from "./config";
import type { SavedStealthAccount } from "./storage";

export function savedStealthAccounts(accounts: SavedStealthAccount[], keystoreAccount: string) {
  return accounts.filter(account =>
    account.keystoreAccount === keystoreAccount &&
    account.executionChainId === config.executionChainId &&
    account.factory.toLowerCase() === config.factory?.toLowerCase() &&
    account.implementation.toLowerCase() === config.implementation?.toLowerCase(),
  );
}

export function stealthAccountName(index: number, nickname?: string) {
  return nickname || `Account ${String(index + 1).padStart(2, "0")}`;
}
