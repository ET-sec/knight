// Drives Knight's localhost passkey page in a real Chromium with Chrome's
// virtual authenticator (the DevTools WebAuthn domain), so the page's
// WebAuthn calls run in a real browser without hardware. Reads one page
// address per line on standard input, clicks the page's button, and prints
// "done <address>" once the page reports it posted the answer.
import { createInterface } from "node:readline";
import { chromium } from "playwright";

const browser = await chromium.launch();
const context = await browser.newContext();
const page = await context.newPage();
const cdp = await context.newCDPSession(page);
await cdp.send("WebAuthn.enable");
await cdp.send("WebAuthn.addVirtualAuthenticator", {
  options: {
    protocol: "ctap2",
    transport: "internal",
    hasResidentKey: true,
    hasUserVerification: true,
    isUserVerified: true,
    automaticPresenceSimulation: true,
  },
});

for await (const line of createInterface({ input: process.stdin })) {
  const url = line.trim();
  if (!url) continue;
  await page.goto(url);
  await page.click("#go");
  await page.waitForFunction(() => document.getElementById("status").textContent.length > 0, null, { timeout: 30000 });
  console.log(`done ${url} ${await page.textContent("#status")}`);
}
await browser.close();
