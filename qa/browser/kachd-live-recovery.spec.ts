import { randomUUID } from "node:crypto";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";

import { api, site } from "./loopback";

test.beforeEach(async ({ baseURL }) => { expect(baseURL).toBe(site); });
const alice = process.env.KACHD_E2E_USER_A;
const bob = process.env.KACHD_E2E_USER_B;
const passwordA = process.env.KACHD_E2E_PASSWORD_A;
const passwordB = process.env.KACHD_E2E_PASSWORD_B;

declare global {
  interface Window {
    kachdTestSocket?: WebSocket;
  }
}

async function request(method: string, path: string, token: string, body?: object) {
  const result = await fetch(new URL("/api/v1" + path, api), {
    method, redirect: "error",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!result.ok) throw new Error(method + " " + path + " returned HTTP " + result.status);
  return result.status === 204 ? undefined : (await result.json()).data;
}

async function signIn(page: Page, username: string, password: string) {
  await page.goto("/sign-in?server=" + encodeURIComponent(api));
  await page.locator("#kachd-identifier").fill(username);
  await page.locator("#kachd-password").fill(password);
  const response = page.waitForResponse(r => r.url() === api + "/api/v1/auth/login" && r.request().method() === "POST");
  await page.locator('form button[type="submit"]').click();
  const result = await response;
  expect(result.status()).toBe(200);
  return (await result.json()).data.token as string;
}

async function openChannel(page: Page, room: string) {
  await expect(page.getByRole("button", { name: "Communities", exact: true })).toBeVisible();
  await page.reload();
  await page.getByRole("button", { name: "Communities", exact: true }).click();
  await page.locator("aside button").filter({ hasText: room }).click();
  await page.locator("aside button").filter({ hasText: "general" }).first().click();
  await expect(page.getByPlaceholder("Message #general")).toBeVisible();
}

async function observeSocket(context: BrowserContext) {
  await context.addInitScript(() => {
    const Original = window.WebSocket;
    window.WebSocket = class extends Original {
      constructor(url: string | URL, protocols?: string | string[]) {
        super(url, protocols);
        if (new URL(this.url).pathname === "/api/v1/ws") window.kachdTestSocket = this;
      }
    };
  });
}

test("a rejected sign-in explains the credentials error", async ({ page }) => {
  await page.goto("/sign-in?server=" + encodeURIComponent(api));
  await page.locator("#kachd-identifier").fill("qa" + randomUUID().slice(0, 8));
  await page.locator("#kachd-password").fill(randomUUID());
  const denial = page.waitForResponse(r => r.url() === api + "/api/v1/auth/login" && r.request().method() === "POST");
  await page.locator('form button[type="submit"]').click();
  expect((await denial).status()).toBe(401);
  await expect(page.getByRole("alert").filter({ hasText: /incorrect.*password/i })).toBeVisible();
});

test("a reconnected quiet channel displays the message sent during the outage", async ({ browser, baseURL }) => {
  test.skip(!alice || !bob || !passwordA || !passwordB, "Provide two dedicated Kachd QA accounts.");
  test.setTimeout(90_000);
  const sender = await browser.newContext({ baseURL });
  const receiver = await browser.newContext({ baseURL });
  await observeSocket(receiver);
  const a = await sender.newPage();
  const b = await receiver.newPage();
  const tokens: string[] = [];
  let roomId: string | undefined;
  try {
    tokens.push(await signIn(a, alice!, passwordA!));
    tokens.push(await signIn(b, bob!, passwordB!));
    const name = "Reconnect QA " + randomUUID().slice(0, 8);
    const room = await request("POST", "/communities", tokens[0], { name, visibility: "private" });
    roomId = room.id;
    expect(room.visibility).toBe("private");
    const invite = await request("POST", `/communities/${roomId}/invites`, tokens[0], { maxUses: 1 });
    await request("POST", `/invites/${encodeURIComponent(invite.code)}/redeem`, tokens[1], {});
    await Promise.all([openChannel(a, name), openChannel(b, name)]);
    await b.waitForFunction(() => window.kachdTestSocket?.readyState === WebSocket.OPEN);

    async function send(text: string) {
      await a.getByPlaceholder("Message #general").fill(text);
      await a.getByRole("button", { name: "Send message", exact: true }).click();
      await expect(a.getByText(text, { exact: true }).first()).toBeVisible();
    }
    const before = "Before outage " + randomUUID();
    await send(before);
    await expect(b.getByText(before, { exact: true })).toBeVisible();

    const missed = "During outage " + randomUUID();
    await receiver.setOffline(true);
    try {
      await b.evaluate(() => window.kachdTestSocket!.close(1000, "QA network interruption"));
      await b.waitForFunction(() => window.kachdTestSocket?.readyState !== WebSocket.OPEN);
      await send(missed);
      await expect(b.getByText(missed, { exact: true })).toHaveCount(0);
    } finally {
      await receiver.setOffline(false);
    }
    // No further message, navigation or manual refresh should be necessary.
    await expect(b.getByText(missed, { exact: true })).toBeVisible({ timeout: 15_000 });
    const after = "After recovery " + randomUUID();
    await send(after);
    await expect(b.getByText(after, { exact: true })).toBeVisible();
    await expect(b.getByText(missed, { exact: true })).toHaveCount(1);
  } finally {
    try {
      if (roomId) await request("DELETE", "/communities/" + roomId, tokens[0]);
    } finally {
      try {
        await Promise.all(tokens.map(token => request("POST", "/auth/logout", token, {})));
      } finally {
        await Promise.all([sender.close(), receiver.close()]);
      }
    }
  }
});
