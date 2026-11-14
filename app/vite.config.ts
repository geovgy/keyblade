import { defineConfig, loadEnv, type ProxyOptions } from "vite";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react-swc";
import { nodePolyfills } from "vite-plugin-node-polyfills";

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const proxy: Record<string, ProxyOptions> = {};
  if (env.BUNDLER_PROXY_URL)
    proxy["/rpc/bundler"] = {
      target: env.BUNDLER_PROXY_URL,
      changeOrigin: true,
      rewrite: () => "",
      headers: env.BUNDLER_API_KEY
        ? { Authorization: `Bearer ${env.BUNDLER_API_KEY}` }
        : {},
    };
  return {
    server: { proxy },
    plugins: [
      tailwindcss(),
      react(),
      nodePolyfills({
        // Whether to polyfill specific globals.
        globals: {
          Buffer: true,
          global: true,
          process: true,
        },
        // Whether to polyfill `node:` protocol imports.
        protocolImports: true,
      }),
    ],
    optimizeDeps: {
      exclude: ["@aztec-foundation/bb.js"],
    },
    resolve: {
      alias: {
        "@": new URL("./src", import.meta.url).pathname,
        pino: "pino/browser.js",
      },
    },
  };
});
