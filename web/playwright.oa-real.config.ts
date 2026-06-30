import { defineConfig, devices } from "@playwright/test";
import * as dotenv from "dotenv";

dotenv.config({ path: "../.vscode/.env" });

export default defineConfig({
  timeout: 60_000,
  expect: {
    timeout: 15_000,
  },
  reporter: [["list"]],
  testMatch: /.*\/tests\/e2e\/auth\/oa_sso_real\.spec\.ts/,
  use: {
    baseURL: process.env.BASE_URL || "http://localhost:3000",
    proxy: process.env.PLAYWRIGHT_PROXY
      ? {
          server: process.env.PLAYWRIGHT_PROXY,
          bypass: "localhost,127.0.0.1,::1",
        }
      : undefined,
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1280, height: 720 },
      },
    },
  ],
});
