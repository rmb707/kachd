import { defineConfig, devices } from "@playwright/test";
import { site } from "./loopback";

export default defineConfig({
  testDir: ".",
  testMatch: /kachd-live-.*\.spec\.ts/,
  workers: 1,
  forbidOnly: true,
  retries: 0,
  timeout: 30_000,
  expect: { timeout: 10_000 },
  use: {
    ...devices["Desktop Chrome"],
    channel: "chrome",
    baseURL: site,
    trace: "off",
    video: "off",
    screenshot: "off",
    actionTimeout: 10_000,
    serviceWorkers: "block",
    launchOptions: { args: ["--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--no-proxy-server"] },
  },
});
