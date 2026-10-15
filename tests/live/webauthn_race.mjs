// Loads Knight's passkey page in a real Chromium with Chrome's virtual
// authenticator, waits, then clicks when told. Standard input: the page
// address, then "click". Prints "loaded", then "status <text>".
import { createInterface } from "node:readline";
import { chromium } from "playwright";

const browser = await chromium.launch();
const context = await browser.newContext();
const page = await context.newPage();
const cdp = await context.newCDPSession(page);
await cdp.send("WebAuthn.enable");
await cdp.send("WebAuthn.addVirtualAuthenticator", {
  options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
});
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
await page.goto((await lines.next()).value.trim());
console.log("loaded");
await lines.next();
await page.click("#go");
await page.waitForFunction(() => document.getElementById("status").textContent.length > 0, null, { timeout: 30000 });
console.log(`status ${await page.textContent("#status")}`);
await browser.close();
