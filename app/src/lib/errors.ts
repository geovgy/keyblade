import { BaseError, RpcRequestError } from "viem";

/** Viem's full messages include signed calldata; keep status messages readable. */
export function errorText(error: unknown): string {
  if (!error || typeof error !== "object") return String(error);
  if (error instanceof BaseError && error.walk(cause =>
    cause instanceof RpcRequestError && cause.code === -32003 &&
    (cause.data as { code?: string } | undefined)?.code === "l1_tip_underfunded",
  )) return "EEZ Composer declined the signed priority fee. Use Check / retry to keep the same fees, or Refresh proof for a new quote.";
  const value = error as {
    shortMessage?: string;
    details?: string;
    message?: string;
  };
  const message =
    value.shortMessage ?? value.message?.split("\n\n")[0] ?? "Operation failed";
  const details =
    value.details &&
    value.details.length < 300 &&
    !/0x[\da-f]{80}/i.test(value.details)
      ? value.details
      : undefined;
  return [message.slice(0, 500), details].filter(Boolean).join(" ");
}
