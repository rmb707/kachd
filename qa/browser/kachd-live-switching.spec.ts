// Real Kachd API, no mocked responses. Use a disposable loopback instance with
// open registration, an existing owner and no LiveKit. See docs/qa/KACHD-E2E.md.
import { randomUUID } from "node:crypto";
import { expect, test as base, type Page } from "@playwright/test";
import { KachdClient } from "./fixture";

import { api as origin, site } from "./loopback";
const mediaOutage = process.env.KACHD_E2E_MEDIA_OUTAGE === "1";
const test = base.extend<{ account: KachdClient; dmPeers: boolean }>({
  dmPeers: false,
  account: async ({ page, baseURL, dmPeers }, runTest) => {
    expect(baseURL).toBe(site);
    const accounts: { client: KachdClient; username: string }[] = [];
    async function register(displayName: string) {
      const username = "qa" + randomUUID().slice(0, 8);
      const password = randomUUID();
      const { user, token } = await new KachdClient().register({
        username, displayName, email: `${username}@example.invalid`, password,
      });
      const client = new KachdClient(token);
      accounts.push({ client, username });
      return { client, user, username, password };
    }
    try {
      const { client, username, password } = await register("Sam");
      for (const name of dmPeers ? ["Rowan", "Marin"] : []) {
        const peer = await register(name);
        await client.createDm(peer.user.id);
      }
      const room = await client.createCommunity({ name: "Workshop", visibility: "private" });
      await client.createChannel(room.id, { name: "plans", kind: "text" });
      await client.createChannel(room.id, { name: "studio", kind: "voice" });
      const general = (await client.channels(room.id)).find(ch => ch.name === "general")!;
      await client.sendMessage(general.id, "Lunch at noon?");
      await page.goto("/sign-in?server=" + encodeURIComponent(origin));
      await page.locator("#kachd-identifier").fill(username);
      await page.locator("#kachd-password").fill(password);
      await page.locator('form button[type="submit"]').click();
      await expect(page.getByRole("button", { name: "Communities", exact: true })).toBeVisible();
      await runTest(client);
    } finally {
      // Only delete users this test just registered; deletion revokes all their sessions.
      const outcomes = await Promise.all(accounts.map(({ client, username }) => fetch(origin + "/api/v1/account", {
        method: "DELETE", redirect: "error", headers: { Authorization: `Bearer ${client.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ confirmUsername: username }),
      }).then(r => r.status)));
      expect(outcomes.every(status => status === 204), `Account cleanup: ${outcomes}`).toBe(true);
    }
  },
});

const sidebar = (page: Page, name: string) => page.locator("aside button").filter({ hasText: name }).first();
async function channels(account: KachdClient) {
  const workshop = (await account.communities()).find(room => room.name === "Workshop")!;
  return account.channels(workshop.id);
}

async function openGeneral(page: Page) {
  await page.getByRole("button", { name: "Communities", exact: true }).click();
  await sidebar(page, "general").click();
  await expect(page.getByText("Lunch at noon?", { exact: true })).toBeVisible();
}

test("each channel keeps its own draft and reply", async ({ page, account }) => {
  await openGeneral(page);
  await page.getByText("Lunch at noon?", { exact: true }).hover();
  await page.getByTitle("Reply", { exact: true }).click();
  await page.getByPlaceholder("Message #general").fill("Yes, outside.");
  await sidebar(page, "plans").click();
  await expect(page.getByPlaceholder("Message #plans")).toHaveValue("");
  await expect(page.getByText(/Replying to/)).toHaveCount(0);
  await page.getByPlaceholder("Message #plans").fill("Meet on Friday");
  await sidebar(page, "general").click();
  await expect(page.getByPlaceholder("Message #general")).toHaveValue("Yes, outside.");
  await expect(page.getByText(/Replying to/)).toBeVisible();
  await page.getByRole("button", { name: "Send message", exact: true }).click();
  await expect(page.getByPlaceholder("Message #general")).toHaveValue("");
  await expect(page.getByText(/Replying to/)).toHaveCount(0);
  const general = (await channels(account)).find(ch => ch.name === "general")!;
  const [original, reply] = await account.messages(general.id);
  expect(reply).toMatchObject({ content: "Yes, outside.", replyToId: original.id });
  await sidebar(page, "plans").click();
  await expect(page.getByPlaceholder("Message #plans")).toHaveValue("Meet on Friday");
});

async function holdSendReceipt(page: Page, path = "**/channels/*/messages") {
  let release!: () => void;
  const hold = new Promise<void>(resolve => { release = resolve; });
  // Commit the real message, but let its WebSocket echo win the race against HTTP.
  await page.route(path, async route => {
    if (route.request().method() !== "POST") return route.continue();
    const response = await route.fetch();
    await hold;
    await route.fulfill({ response });
  });
  return release;
}

test("an echo and late receipt render once and keep a new draft in the same channel", async ({ page, account }) => {
  await openGeneral(page);
  const release = await holdSendReceipt(page);
  const input = page.getByPlaceholder("Message #general");
  const submit = page.getByRole("button", { name: "Send message", exact: true });
  const sent = "On my way";
  try {
    await input.fill(sent);
    await submit.click();
    await expect(page.getByText(sent, { exact: true })).toHaveCount(1);
    await input.fill("ETA five minutes");
  } finally {
    release();
  }
  await expect(submit).toBeEnabled();
  await expect(input).toHaveValue("ETA five minutes");
  await expect(page.getByText(sent, { exact: true })).toHaveCount(1);
  const general = (await channels(account)).find(ch => ch.name === "general")!;
  expect((await account.messages(general.id)).map(m => m.content)).toEqual(["Lunch at noon?", sent]);
});

test("a delayed send cannot post into another timeline or erase the next draft", async ({ page, account }) => {
  await openGeneral(page);
  const release = await holdSendReceipt(page);
  const sent = "See you there";
  const submit = page.getByRole("button", { name: "Send message", exact: true });
  const next = page.getByPlaceholder("Message #plans");
  try {
    await page.getByPlaceholder("Message #general").fill(sent);
    await submit.click();
    await expect(page.getByText(sent, { exact: true })).toHaveCount(1);
    await sidebar(page, "plans").click();
    await expect(page.getByText("No messages yet", { exact: true })).toBeVisible();
    await next.fill("Friday afternoon");
  } finally {
    release();
  }
  await expect(submit).toBeEnabled();
  await expect(next).toHaveValue("Friday afternoon");
  await expect(page.getByText(sent, { exact: true })).toHaveCount(0);
  const plans = (await channels(account)).find(ch => ch.name === "plans")!;
  expect(await account.messages(plans.id)).toEqual([]);
  await sidebar(page, "general").click();
  await expect(page.getByText(sent, { exact: true })).toHaveCount(1);
  await expect(page.getByPlaceholder("Message #general")).toHaveValue("");
});

test("a late file receipt stays in its original channel with the right caption", async ({ page, account }) => {
  await openGeneral(page);
  const release = await holdSendReceipt(page);
  const caption = "Picnic list";
  const submit = page.getByRole("button", { name: "Send message", exact: true });
  try {
    await page.getByPlaceholder("Message #general").fill(caption);
    await page.locator('form input[type="file"]').setInputFiles({
      name: "picnic.txt", mimeType: "text/plain", buffer: Buffer.from("Water, sandwiches, fruit"),
    });
    await expect(page.getByText(caption, { exact: true })).toHaveCount(1);
    await sidebar(page, "plans").click();
    await page.getByPlaceholder("Message #plans").fill("Proposal for Tuesday");
  } finally {
    release();
  }
  await expect(submit).toBeEnabled();
  await expect(page.getByPlaceholder("Message #plans")).toHaveValue("Proposal for Tuesday");
  await expect(page.getByText(caption, { exact: true })).toHaveCount(0);
  const general = (await channels(account)).find(ch => ch.name === "general")!;
  const messages = await account.messages(general.id);
  expect(messages).toHaveLength(2);
  expect(messages[1]).toMatchObject({ content: caption, attachments: [{ filename: "picnic.txt" }] });
});

// Only these cases need peers. Three full passes otherwise exhaust the server’s
// 60 registrations/minute before the final assertions can run.
const dmTest = test.extend({ dmPeers: true });

dmTest("a DM draft stays with its recipient; the composer discloses server-readable text", async ({ page, account }) => {
  await page.getByRole("button", { name: "Messages", exact: true }).click();
  await sidebar(page, "Marin").click();
  await page.getByPlaceholder("Message Marin").fill("Your notes");
  await sidebar(page, "Rowan").click();
  await expect(page.getByPlaceholder("Message Rowan")).toHaveValue("");
  await sidebar(page, "Marin").click();
  await expect(page.getByPlaceholder("Message Marin")).toHaveValue("Your notes");
  await expect(page.getByText(/not end-to-end encrypted/i)).toBeVisible();
  await page.getByRole("button", { name: "Send DM", exact: true }).click();
  await expect(page.getByPlaceholder("Message Marin")).toHaveValue("");
  const conversations = await account.conversations();
  expect(conversations).toHaveLength(2);
  for (const dm of conversations) {
    const messages = await account.dmMessages(dm.id);
    const forMarin = dm.participants.some(p => p.displayName === "Marin");
    expect(messages.map(m => m.content)).toEqual(forMarin ? ["Your notes"] : []);
  }
});

dmTest("a late DM receipt never appears under the next recipient", async ({ page, account }) => {
  await page.getByRole("button", { name: "Messages", exact: true }).click();
  await sidebar(page, "Marin").click();
  const release = await holdSendReceipt(page, "**/conversations/*/messages");
  const submit = page.getByRole("button", { name: "Send DM", exact: true });
  const receipt = page.locator("p").filter({ hasText: /^For Marin only$/ });
  const next = page.getByPlaceholder("Message Rowan");
  try {
    await page.getByPlaceholder("Message Marin").fill("For Marin only");
    await submit.click();
    await expect(receipt).toHaveCount(1);
    await sidebar(page, "Rowan").click();
    await expect(page.getByText("No messages yet", { exact: true })).toBeVisible();
    await next.fill("Rowan's agenda");
  } finally {
    release();
  }
  await expect(submit).toBeEnabled();
  await expect(next).toHaveValue("Rowan's agenda");
  await expect(receipt).toHaveCount(0);
  const rowan = (await account.conversations()).find(dm => dm.participants.some(p => p.displayName === "Rowan"))!;
  expect(await account.dmMessages(rowan.id)).toEqual([]);
  await sidebar(page, "Marin").click();
  await expect(receipt).toHaveCount(1);
  await expect(page.getByPlaceholder("Message Marin")).toHaveValue("");
});

test("a failed send keeps its draft for an explicit retry after reconnect", async ({ page, account }) => {
  await openGeneral(page);
  const submit = page.getByRole("button", { name: "Send message", exact: true });
  const input = page.getByPlaceholder("Message #general");
  const text = "Confirm after reconnect";
  await input.fill(text);
  await page.context().setOffline(true);
  try {
    await submit.click();
    await expect(page.getByRole("alert").filter({ hasText: "Can't reach the server" })).toBeVisible();
    await expect(input).toHaveValue(text);
  } finally {
    await page.context().setOffline(false);
  }
  const general = (await channels(account)).find(ch => ch.name === "general")!;
  expect((await account.messages(general.id)).map(m => m.content)).toEqual(["Lunch at noon?"]);
  await submit.click();
  await expect(input).toHaveValue("");
  await expect(page.getByText(text, { exact: true })).toHaveCount(1);
  expect((await account.messages(general.id)).map(m => m.content)).toEqual(["Lunch at noon?", text]);
});

test("unavailable voice cannot publish presence or show a successful join", async ({ page, account }) => {
  expect((await account.discover()).features.livekitConfigured).toBe(mediaOutage);
  await openGeneral(page);
  await sidebar(page, "studio").click();
  await expect(page.getByRole("heading", { name: "studio" })).toBeVisible();
  const studio = (await channels(account)).find(ch => ch.name === "studio")!;
  const join = page.getByRole("button", { name: "Join Voice" });
  if (mediaOutage) {
    // Only attempt media on an explicitly configured, unused loopback port.
    const { url, token } = await account.voiceToken(studio.id);
    expect(Boolean(token)).toBe(true);
    expect(url).toMatch(/^ws:\/\/127\.0\.0\.1:18647\/?$/);
    const joins: string[] = [];
    page.on("request", req => {
      if (req.method() === "POST" && req.url().endsWith(`/voice/${studio.id}/join`)) joins.push(req.url());
    });
    const tokenResponse = page.waitForResponse(r => r.url() === origin + "/api/v1/livekit/token" && r.request().method() === "POST");
    await join.click();
    expect((await tokenResponse).status()).toBe(200);
    await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
    await expect(join).toBeEnabled();
    expect(joins).toEqual([]);
  } else {
    await expect(page.getByText(/voice is not configured/i)).toBeVisible();
    await expect(join).toHaveCount(0);
    await expect(account.voiceToken(studio.id)).rejects.toMatchObject({ status: 503 });
  }
  await expect(page.getByText(/Joined voice:/)).toHaveCount(0);
  expect(await account.voiceParticipants(studio.id)).toEqual([]);
});
