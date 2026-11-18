import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { WagmiProvider } from "wagmi";
import { ConnectKitProvider } from "connectkit";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { walletConfig } from "./lib/wallet";
import "./index.css";
import App from "./App";
const client = new QueryClient();
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <WagmiProvider config={walletConfig}>
      <QueryClientProvider client={client}>
        <ConnectKitProvider customTheme={{
          "--ck-font-family": '"Public Sans", sans-serif',
          "--ck-border-radius": "7px",
          "--ck-body-background": "#fdfcf9",
          "--ck-body-color": "#292d2b",
          "--ck-primary-button-background": "#f4f1eb",
          "--ck-primary-button-color": "#292d2b",
          "--ck-primary-button-hover-background": "#ebe6dd",
          "--ck-focus-color": "#a17c3b",
        }}>
          <App />
        </ConnectKitProvider>
      </QueryClientProvider>
    </WagmiProvider>
  </StrictMode>,
);
