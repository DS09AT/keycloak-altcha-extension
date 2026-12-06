// SPDX-License-Identifier: Apache-2.0
// Runs inside the Playwright image, in the network namespace of the Keycloak container, so the pages
// are a secure context (localhost) as the widget's Web Crypto worker requires.
import { chromium } from "playwright";

const base = process.env.KEYCLOAK_URL ?? "http://localhost:8080";
const auth = `${base}/realms/test/protocol/openid-connect/auth?client_id=account-console&response_type=code&scope=openid`
  + "&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  + `&redirect_uri=${encodeURIComponent(base + "/realms/test/account/")}`;
const account = /\/realms\/test\/account\//;

const selected = (process.env.FLOWS ?? "login,reset credentials,registration").split(",");
const browser = await chromium.launch();

const display = process.env.DISPLAY_MODE ?? "invisible";
const footer = process.env.FOOTER !== "hidden";
// Realm localization overrides set by tools/browser_test.py, otherwise the extension's English texts.
const linkLabel = process.env.LINK_LABEL ?? "ALTCHA website (opens in a new tab)";
const footerText = process.env.FOOTER_TEXT ?? "Protected by ALTCHA";

// Proves the page carries the bot check; without it every flow below would pass unprotected. The standard
// display must show the checkbox with the extension's own label, and the footer only when it is wanted.
async function widget(page) {
  await page.waitForSelector("altcha-widget", { state: "attached", timeout: 10000 });
  if (display !== "standard") {
    return;
  }
  const box = page.locator("altcha-widget");
  try {
    await box.locator("label").first().waitFor({ state: "visible", timeout: 10000 });
  } catch (error) {
    throw new Error(`checkbox not shown: ${(await box.evaluate((w) => w.outerHTML)).slice(0, 400)}`);
  }
  // The link label is the extension's own text, so it proves the localised strings reached the widget.
  const link = box.getByRole("link", { name: linkLabel, exact: true });
  if (!footer && await box.locator("a").count() > 0) {
    throw new Error("hidden footer still leaves a link in the widget");
  }
  if ((await link.count() > 0) !== footer) {
    throw new Error(`footer expected ${footer ? "visible" : "hidden"}: ${await box.innerText()}`);
  }
  if (footer) {
    await footerMarkup(page, link);
  }
}

// The widget renders the footer as HTML, so realm texts must arrive as plain text: one fixed link with
// the label as aria-label, no injected element, attribute or expanded $-pattern, and no handler that runs
// on focus or hover.
async function footerMarkup(page, link) {
  const markup = () => page.evaluate(() => {
    const box = document.querySelector("altcha-widget");
    const paragraph = box.querySelector(".altcha-footer p");
    return {
      links: [...paragraph.querySelectorAll("a")].map((a) => ({
        attributes: [...a.attributes].map((attribute) => attribute.name).sort(),
        href: a.getAttribute("href"),
        label: a.getAttribute("aria-label"),
        text: a.textContent,
      })),
      text: paragraph.textContent,
      bold: box.querySelectorAll(".altcha-footer b").length,
      injected: document.querySelectorAll("[data-injected]").length,
      handlers: [...box.querySelectorAll("*")].flatMap((node) => [...node.attributes]
        .filter((attribute) => attribute.name.startsWith("on")).map((attribute) => attribute.name)),
    };
  });
  const expected = JSON.stringify({
    links: [{ attributes: ["aria-label", "href", "rel", "target"], href: "https://altcha.org/", label: linkLabel, text: "ALTCHA" }],
    text: footerText,
    bold: 0,
    injected: 0,
    handlers: [],
  });
  const found = JSON.stringify(await markup());
  if (found !== expected) {
    throw new Error(`footer markup ${found}, expected ${expected}`);
  }
  await link.focus();
  await link.hover();
  // The browser reports CSP violations in a separate task.
  await page.waitForTimeout(250);
  const effects = await page.evaluate(() => ({
    injected: window.__altchaInjected,
    handlers: window.__violations.filter((v) => v.inWidget),
  }));
  if (effects.injected !== undefined || effects.handlers.length > 0) {
    throw new Error(`footer ran injected code: ${JSON.stringify(effects)}`);
  }
}
const failures = [];

async function run(name, steps, before) {
  if (!selected.includes(name)) {
    return;
  }
  const context = await browser.newContext();
  const page = await context.newPage();
  if (before) {
    await before(page);
  }
  await page.addInitScript(() => {
    window.__violations = [];
    document.addEventListener("securitypolicyviolation", (e) => {
      window.__violations.push({
        blocked: e.blockedURI,
        source: e.sourceFile,
        directive: e.violatedDirective,
        effective: e.effectiveDirective,
        inWidget: e.target instanceof Element && e.target.closest("altcha-widget") !== null,
      });
    });
  });
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  try {
    await page.goto(auth);
    await steps(page);
    // Keycloak's own templates contain inline scripts; only violations caused by the bot check count.
    const ours = (await page.evaluate(() => window.__violations).catch(() => []))
      .filter((v) => v.blocked !== "inline" || (v.source ?? "").includes("/altcha/"));
    if (ours.length > 0) {
      failures.push(`${name}: CSP violations ${JSON.stringify(ours)}`);
    }
    const scriptErrors = errors.filter((e) => e.includes("altcha"));
    if (scriptErrors.length > 0) {
      failures.push(`${name}: script errors ${JSON.stringify(scriptErrors)}`);
    }
    console.log(`passed: ${name}`);
  } catch (error) {
    failures.push(`${name}: ${error.message}`);
  } finally {
    await context.close();
  }
}

// Each flow submits right after filling in, usually before the widget has finished, which exercises the held-back submission.
await run("login", async (page) => {
  await widget(page);
  await page.fill("#username", "user-a");
  await page.fill("#password", "Correct-horse-1");
  await Promise.all([page.waitForURL(account, { timeout: 30000 }), page.click("#kc-login")]);
});

// After the username step the same request renders the password step, which must carry one widget only.
await run("identity-first", async (page) => {
  await widget(page);
  await page.fill("#username", "user-a");
  await Promise.all([page.waitForSelector("#password", { timeout: 30000 }), page.click("#kc-login")]);
  await widget(page);
  const widgets = await page.locator("altcha-widget").count();
  if (widgets !== 1) {
    throw new Error(`password step carries ${widgets} widgets`);
  }
  await page.fill("#password", "Correct-horse-1");
  await Promise.all([page.waitForURL(account, { timeout: 30000 }), page.click("#kc-login")]);
});

// The widget module does not load: the form must say so and offer a retry that completes the held login.
let moduleBlocked = true;
await run("widget unavailable", async (page) => {
  await page.fill("#username", "user-a");
  await page.fill("#password", "Correct-horse-1");
  await page.click("#kc-login");
  const alert = page.getByRole("alert");
  await alert.getByText("The browser check could not be completed.").waitFor({ timeout: 10000 });
  moduleBlocked = false;
  await Promise.all([page.waitForURL(account, { timeout: 30000 }), alert.getByRole("button", { name: "Try again" }).click()]);
}, (page) => page.route("**/altcha/altcha.min.js*", (route) => (moduleBlocked ? route.abort() : route.continue())));

// The floating widget has to appear while the check started by the submission runs.
await run("floating visible", async (page) => {
  await page.waitForSelector("altcha-widget", { state: "attached", timeout: 10000 });
  await page.fill("#username", "user-a");
  await page.fill("#password", "Correct-horse-1");
  await Promise.all([
    page.waitForURL(account, { timeout: 30000 }),
    (async () => {
      await page.click("#kc-login");
      await page.waitForSelector("altcha-widget .altcha[data-visible]", { timeout: 5000 });
    })(),
  ]);
});

// The solving worker fails once: after the user's recovery the held submission must still be sent, although
// the theme has already disabled its submit button.
let workerBlocked = true;
await run("worker unavailable", async (page) => {
  await page.waitForSelector("altcha-widget", { state: "attached", timeout: 10000 });
  await page.fill("#username", "user-a");
  await page.fill("#password", "Correct-horse-1");
  await page.click("#kc-login");
  await page.getByText("The browser check could not be completed.").first().waitFor({ timeout: 15000 });
  workerBlocked = false;
  const recover = display === "invisible"
    ? page.getByRole("button", { name: "Try again" }).click()
    : page.locator("altcha-widget input[type=checkbox]").click();
  await Promise.all([page.waitForURL(account, { timeout: 30000 }), recover]);
}, (page) => page.route("**/altcha/pbkdf2.js*", (route) => (workerBlocked ? route.abort() : route.continue())));

await run("reset credentials", async (page) => {
  await page.click("a[href*='reset-credentials']");
  await widget(page);
  await page.fill("#username", "user-a");
  await Promise.all([page.waitForNavigation({ timeout: 30000 }), page.click("[type=submit]")]);
  if (await page.locator("text=We could not confirm").count() > 0) {
    throw new Error("bot check rejected the submission");
  }
});

await run("registration", async (page) => {
  await page.click("a[href*='registration']");
  await widget(page);
  const user = `browser-${Date.now()}`;
  await page.fill("#username", user);
  await page.fill("#email", `${user}@example.test`);
  await page.fill("#firstName", "Browser");
  await page.fill("#lastName", "Test");
  await page.fill("#password", "Correct-horse-2");
  await page.fill("#password-confirm", "Correct-horse-2");
  await Promise.all([page.waitForURL(account, { timeout: 30000 }), page.click("[type=submit]")]);
});

await browser.close();
if (failures.length > 0) {
  console.error(failures.join("\n"));
  process.exit(1);
}
