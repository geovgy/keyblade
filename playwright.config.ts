import { defineConfig } from "@playwright/test";

const port = process.env.SANDBOX_PORT ?? "4173";
const baseURL = `http://localhost:${port}`;

export default defineConfig({
  testDir: "./tests/browser",
  testMatch: "**/*.smoke.ts",
  timeout: 10 * 60_000,
  use: { baseURL, browserName: "chromium" },
  webServer: {
    command: "bun run sandbox --no-open",
    env: { SANDBOX_PORT: port },
    url: `${baseURL}/healthz`,
    timeout: 10 * 60_000,
    reuseExistingServer: false,
    stdout: "pipe",
    gracefulShutdown: { signal: "SIGTERM", timeout: 5_000 },
  },
});
