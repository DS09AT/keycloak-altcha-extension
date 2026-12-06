// SPDX-License-Identifier: Apache-2.0
// Captures the screenshots of the README. Run through tools/screenshots.py, which starts
// Keycloak with a synthetic example realm; the images are written to /out.
import { chromium } from "playwright";

const base = "http://localhost:8080";
const realm = process.env.REALM ?? "example";
const console_ = `${base}/admin/master/console/#/${realm}`;

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 1900 }, deviceScaleFactor: 2 });

await page.goto(`${base}/admin/master/console/`);
await page.fill("#username", process.env.ADMIN_USER);
await page.fill("#password", process.env.ADMIN_PASSWORD);
await page.click("#kc-login");
await page.waitForURL(/console/);

async function openFlow(name) {
  await page.goto(`${console_}/authentication`);
  await page.getByRole("link", { name, exact: true }).click();
  await page.getByText("Steps", { exact: true }).waitFor();
}

function row(text) {
  return page.locator("tr", { hasText: text }).last();
}

// The content area from its top down to the given row, so each image shows only what it explains.
async function shotUntil(path, lastRowText) {
  await page.evaluate(() => window.scrollTo(0, 0));
  const main = await page.locator("main").boundingBox();
  const last = await row(lastRowText).boundingBox();
  await page.screenshot({
    path, clip: { x: main.x, y: main.y, width: main.width, height: last.y + last.height + 24 - main.y },
  });
}

// 1. The browser flow with the bot check step in place of the username and password form.
await openFlow("browser with bot check");
await row("browser with bot check Organization").getByRole("button", { name: /Collapse row/ }).click();
await page.waitForTimeout(800);
await shotUntil("/out/flow.png", "Username Password Form with bot check");

// 2. The steps the extension offers when a step is added.
await page.getByRole("button", { name: "Add execution" }).click();
const addDialog = page.getByRole("dialog");
await addDialog.getByPlaceholder(/Search/i).fill("bot check");
await addDialog.getByPlaceholder(/Search/i).press("Enter");
await page.waitForTimeout(500);
await addDialog.screenshot({ path: "/out/add-step.png" });
await addDialog.getByRole("button", { name: "Cancel" }).click();

// 3. The settings of the step.
await row("Username Password Form with bot check").getByRole("button", { name: "Settings" }).click();
const settings = page.getByRole("dialog");
await settings.waitFor();
await page.waitForTimeout(500);
await settings.screenshot({ path: "/out/step-settings.png" });
await settings.getByRole("button", { name: "Cancel" }).click();

// 4. The required action that copies the result into the final login event.
await page.goto(`${console_}/authentication/required-actions`);
await row("Bot check result in the login event").waitFor();
await shotUntil("/out/required-action.png", "Bot check result in the login event");

// 5. The login page of the example realm with the solved checkbox.
const visitor = await browser.newPage({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 });
const login = new URL(`${base}/realms/${realm}/protocol/openid-connect/auth`);
login.search = new URLSearchParams({
  client_id: "account-console", response_type: "code", scope: "openid",
  redirect_uri: `${base}/realms/${realm}/account/`,
  code_challenge_method: "S256", code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
}).toString();
await visitor.goto(login.toString());
await visitor.waitForFunction(() => document.querySelector("altcha-widget")?.getState?.() === "verified");
await visitor.waitForTimeout(500);
await visitor.screenshot({ path: "/out/login.png" });

await browser.close();
