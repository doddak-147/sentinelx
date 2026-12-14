import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  use: {
    baseURL: "http://127.0.0.1:4399",
    channel: process.env.SENTINELX_BROWSER_CHANNEL || undefined,
  },
  webServer: {
    command: "npm run preview -- --port 4399 --strictPort",
    url: "http://127.0.0.1:4399",
    reuseExistingServer: false,
  },
});
