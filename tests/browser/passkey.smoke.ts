import { expect, test } from "@playwright/test";

test("enrolls a passkey, registers it on Anvil, and reloads the active signer", async ({ page, request }) => {
  const rpc = async (path: string, method: string, params: unknown[] = []) => {
    const response = await request.post(path, { data: { jsonrpc: "2.0", id: 1, method, params } });
    expect(response.ok()).toBe(true);
    const body = await response.json();
    expect(body.error).toBeUndefined();
    return body.result;
  };
  expect(await rpc("/rpc/execution", "eth_chainId")).toBe("0x7a69");
  const entryPoints = await rpc("/rpc/bundler", "eth_supportedEntryPoints");
  expect(entryPoints).toHaveLength(1);
  expect(await rpc("/rpc/execution", "eth_getCode", [entryPoints[0], "latest"])).not.toBe("0x");
  const fees = await rpc("/rpc/fees", "pimlico_getUserOperationGasPrice");
  expect(BigInt(fees.standard.maxFeePerGas)).toBeGreaterThan(0n);

  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Set up your keystore" })).toBeVisible();
  await page.getByRole("button", { name: "Create wallet in browser" }).click();
  await expect(page.getByRole("heading", { name: "Register your first signer" })).toBeVisible({ timeout: 20_000 });
  await page.getByRole("button", { name: "Create passkey" }).click();
  const savedPasskey = page.getByLabel("Saved passkey");
  await expect(savedPasskey).toHaveValue(/^localhost:/);
  const signer = (await savedPasskey.locator("option:checked").textContent())?.split(" · ")[0] ?? "";
  expect(signer).toMatch(/^0x[a-f\d]{40}$/i);
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  expect(credentials).toHaveLength(1);
  expect(credentials[0]?.rpId).toBe("localhost");

  const registryPost = page.waitForResponse(
    response => new URL(response.url()).pathname === "/api/registry" && response.request().method() === "POST",
    { timeout: 8 * 60_000 },
  );
  const alert = page.getByRole("alert");
  const registration = Promise.race([
    registryPost,
    alert.waitFor({ state: "visible", timeout: 8 * 60_000 }).then(async () => {
      throw new Error(await alert.innerText());
    }),
  ]);
  const [response] = await Promise.all([
    registration,
    page.getByRole("button", { name: "Register first signer" }).click(),
  ]);
  expect(response.ok(), await response.text()).toBe(true);
  const { hash } = await response.json();
  await expect.poll(async () => (
    await rpc("/rpc/rollup", "eth_getTransactionReceipt", [hash])
  )?.status).toBe("0x1");
  await expect(page.getByRole("heading", { name: "Your accounts" })).toBeVisible();

  await page.getByRole("link", { name: "Settings" }).click();
  const table = page.getByRole("table", { name: "Keystore signers" });
  const row = table.getByRole("row").filter({ hasText: signer });
  await expect(row.getByText("Passkey", { exact: true })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { name: "Settings", exact: true })).toBeVisible();
  await expect(table).toHaveAttribute("aria-busy", "false");
  await expect(row.getByText("Owner", { exact: true })).toBeVisible();
  await expect(row.getByText("Passkey", { exact: true })).toBeVisible();
  await expect(row.getByRole("button", { name: /^Change signer/ })).toBeEnabled();
});
