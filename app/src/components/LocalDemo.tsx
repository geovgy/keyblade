import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useAccount } from "wagmi";
import { Button } from "./button";

export function LocalDemo() {
  const queryClient = useQueryClient();
  const { address } = useAccount();
  const [recipient, setRecipient] = useState("");
  const [status, setStatus] = useState("");
  const [pending, setPending] = useState(false);
  async function fund() {
    setPending(true);
    setStatus("");
    try {
      const response = await fetch("/api/faucet", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ address: recipient || address }),
      });
      if (!response.ok)
        throw new Error("Faucet unavailable. Check the address and retry.");
      setStatus("Address funded with local test ETH.");
      await queryClient.invalidateQueries({ queryKey: ["account-balance"] });
    } catch (error) {
      setStatus(
        error instanceof Error ? error.message : "Faucet request failed.",
      );
    } finally {
      setPending(false);
    }
  }
  return (
    <div className="panel notice">
      <strong>Local test network · Chain 31337</strong>
      <p>
        Test ETH has no value. Authorization runs on this local chain; this demo
        does not use EEZ Composer.
      </p>
      <p>
        Connect a test wallet to sign your configuration. This demo pays local
        test gas for signer registration and changes. Fund your saved account
        address before sending an account transaction.
      </p>
      <label>
        Faucet recipient (leave blank for connected wallet)
        <input
          value={recipient}
          onChange={(event) => setRecipient(event.target.value)}
          placeholder={address ?? "0x…"}
        />
      </label>
      <Button disabled={pending || !(recipient || address)} onClick={fund}>
        {pending ? "Funding…" : "Get local test ETH"}
      </Button>
      {status && <p role="status">{status}</p>}
    </div>
  );
}
