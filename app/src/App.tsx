import { useEffect, useMemo, useState, type MouseEvent } from "react";
import { ConnectKitButton } from "connectkit";
import { ArrowUpRight, Check, Copy, LayoutDashboard, Settings, ShieldCheck } from "lucide-react";
import { toHex } from "viem";
import { config, missingConfig } from "./lib/config";
import { readIdentitySelection, savedSigners, saveIdentitySelection } from "./lib/storage";
import type { KeystoreIdentity } from "./lib/keystore";
import { useRegistry } from "./hooks/useRegistry";
import { useRecovery } from "./hooks/useRecovery";
import { useSignerStatus } from "./hooks/useSignerStatus";
import { errorText } from "./lib/errors";
import { LocalDemo } from "./components/LocalDemo";
import { IdentityPanel } from "./components/identity-panel";
import { RegistryPanel } from "./components/registry-panel";
import { AccountsPanel } from "./components/accounts-panel";
import { Button } from "./components/button";
import "./App.css";

type Page = "accounts" | "settings";
const currentPage = (): Page => window.location.pathname.replace(/\/$/, "") === "/settings" ? "settings" : "accounts";
const deployment = config.registry && config.rollupChainId
  ? { registry: config.registry, chainId: config.rollupChainId }
  : undefined;

export default function App() {
  const [page, setPage] = useState<Page>(currentPage);
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState("");
  const [identity, setIdentity] = useState<KeystoreIdentity | undefined>(() =>
    deployment ? readIdentitySelection(deployment) : undefined,
  );
  const wallet = identity?.ethAddress;
  const scope = useMemo(() => wallet && deployment ? { ...deployment, wallet } : undefined, [wallet]);
  const recovery = useRecovery(scope);
  // Keep receipt tracking alive when navigating between accounts and settings.
  const registry = useRegistry(scope, recovery);
  const snapshot = registry.error ? undefined : registry.data;
  const checkedSigners = useSignerStatus(snapshot, recovery, identity?.nullifyingSecret, registry.isFetching);
  const signers = useMemo(() => checkedSigners?.active ?? (recovery ? savedSigners(recovery) : []), [checkedSigners, recovery]);
  const scopeKey = scope ? `${scope.chainId}:${scope.registry.toLowerCase()}:${scope.wallet.toLowerCase()}` : "";
  const accountAddress = identity ? toHex(BigInt(identity.accountAddress), { size: 32 }) : "";
  const needsFirstSigner = registry.initialNonceUsed === false && recovery?.leaves.length === 0;
  const checkingSetup = !!recovery && registry.initialNonceUsed === undefined && recovery.leaves.length === 0;
  const onboarding = !identity || needsFirstSigner || checkingSetup;
  const title = onboarding ? "Set up your keystore" : page === "settings" ? "Settings" : "Your accounts";

  useEffect(() => {
    const onPopState = () => setPage(currentPage());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);
  useEffect(() => {
    document.title = `${title} · Keystore`;
  }, [title]);
  useEffect(() => {
    if (deployment) saveIdentitySelection(deployment, wallet, true);
  }, [wallet]);

  function selectIdentity(value: KeystoreIdentity | undefined) {
    if (deployment) saveIdentitySelection(deployment, value?.ethAddress);
    setIdentity(value);
    setCopied(false);
    setCopyError("");
  }

  function navigate(event: MouseEvent<HTMLAnchorElement>, destination: Page) {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    window.history.pushState({}, "", destination === "settings" ? "/settings" : "/");
    setPage(destination);
    window.scrollTo(0, 0);
  }

  return (
    <div className="shell">
      <header className="app-header">
        <a className="brand" href="/" onClick={event => navigate(event, "accounts")} aria-label="Keyblade home" aria-describedby="brand-description">
          <img className="brand-mark" src="/keystore.svg" alt="" />
          <span className="brand-text">
            Keyblade
            <small id="brand-description">Anonymous Keystore on EEZ</small>
          </span>
        </a>
        <nav className="main-nav" aria-label="Main navigation">
          <a href="/" onClick={event => navigate(event, "accounts")} aria-current={page === "accounts" ? "page" : undefined}>
            <LayoutDashboard size={16} aria-hidden="true" /> Accounts
          </a>
          <a href="/settings" onClick={event => navigate(event, "settings")} aria-current={page === "settings" ? "page" : undefined}>
            <Settings size={16} aria-hidden="true" /> Settings
          </a>
        </nav>
        <div className="wallet-connect"><ConnectKitButton.Custom>{({ isConnected, show, truncatedAddress }) => (
          <button type="button" className="wallet-button" onClick={show}>{isConnected ? truncatedAddress : "Connect wallet"}<ArrowUpRight size={15} aria-hidden="true" /></button>
        )}</ConnectKitButton.Custom></div>
      </header>
      <aside className="notice demo-disclaimer" aria-label="Demo disclaimer">
        Keyblade is a proof of concept for a privacy-preserving cross-chain keystore on EEZ devnet (Ethereum mainnet and RollupX).{" "}
        You can manage signing permissions on RollupX and use zero-knowledge proofs to authorize transactions from stealth accounts on Ethereum without revealing the signer's address.{" "}
        <strong>The code has not been audited.</strong>{" "}
        Use only funds you can afford to lose. We recommend using no more than $10–$20 worth of ETH.
      </aside>
      <main>
        <div className="intro page-intro">
          <div>
            <h1>{title}</h1>
            <p>{onboarding ? "Set up an identity wallet and a signer to start using stealth accounts."
              : page === "settings"
              ? "Manage the signers and permissions in your keystore."
              : "Your keystore, your stealth accounts. Manage balances and send transactions."}</p>
          </div>
          {config.localDemo && <span className="network-tag">Local test network · 31337</span>}
        </div>
        {missingConfig.length > 0 && <div role="alert" className="panel notice">
          Setup required: {missingConfig.join(", ")}. Configure the app environment with verified deployment values.
        </div>}

        {checkingSetup && (registry.error
          ? <div role="alert" className="panel stack"><p>{errorText(registry.error)}</p><div><Button variant="outline" onClick={() => void registry.refetch()} disabled={registry.isFetching}>Retry registry check</Button></div></div>
          : <p role="status" className="panel">Checking signer registration…</p>)}

        {scope && identity && recovery && <div hidden={checkingSetup || (page !== "settings" && !needsFirstSigner)}>
          <RegistryPanel key={scopeKey} scope={scope} identity={identity} recovery={recovery} registry={registry} signers={signers} checkedSigners={checkedSigners} bootstrap={needsFirstSigner} />
        </div>}

        <section hidden={page !== "accounts"} aria-label="Accounts page">
          {identity && scope && recovery && (!onboarding || !!recovery.accounts.length) && <>
            {registry.change.isSuccess && !registry.change.variables?.owner && registry.change.variables?.identity.ethAddress === identity.ethAddress &&
              <div className="notice setup-notice" role="status">Your first signer is registered. You can create a stealth account below.</div>}
            <section className="panel account-overview" aria-label="Keystore account">
              <div className="overview-title"><span className="overview-icon"><ShieldCheck size={22} aria-hidden="true" /></span>
                <div><h2>Account address</h2></div>
                <a className="text-link" href="/settings" onClick={event => navigate(event, "settings")}><Settings size={15} aria-hidden="true" /> Manage signers</a>
              </div>
              <div className="overview-address"><code>{accountAddress}</code>
                <button type="button" className="copy-address" aria-label="Copy keystore account address" onClick={async () => {
                  try { await navigator.clipboard.writeText(accountAddress); setCopied(true); setCopyError(""); }
                  catch { setCopyError("Could not copy the address. Select it to copy manually."); }
                }}>{copied ? <Check size={17} /> : <Copy size={17} />}</button>
              </div>
              <div className="overview-wallet">{recovery?.identityNickname && <strong>{recovery.identityNickname}</strong>}<code>{identity.ethAddress}</code></div>
              {copyError && <p role="alert">{copyError}</p>}
            </section>
            {registry.error && <div role="alert" className="notice">{errorText(registry.error)}</div>}
            <AccountsPanel key={scopeKey} scope={scope} identity={identity} recovery={recovery} snapshot={snapshot} signers={signers} checkedSigners={checkedSigners} statusUnavailable={!!registry.error} />
          </>}
        </section>

        <div hidden={page !== "settings" && !onboarding}>
          <IdentityPanel identity={identity} onIdentityChange={selectIdentity} disabled={registry.change.isPending || registry.resolve.isPending} />
        </div>
        {config.localDemo && <details hidden={page !== "settings"} className="panel utility-panel"><summary>Local test network &amp; faucet</summary><LocalDemo /></details>}
      </main>
      <footer><span>Keystore <span className="footer-divider">/</span> EEZ</span><span>Browser-local recovery · Proofs created in your browser</span></footer>
    </div>
  );
}
