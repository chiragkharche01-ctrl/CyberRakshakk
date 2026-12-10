import chromium from "@sparticuz/chromium";
import puppeteer from "puppeteer-core";
import fs from "fs";
const BASE = "http://127.0.0.1:8765", MAIL = "/tmp/ui/mail.jsonl", SHOTS = "/tmp/ui/shots";
fs.mkdirSync(SHOTS, { recursive: true });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const mails = () => fs.readFileSync(MAIL, "utf8").trim().split("\n").filter(Boolean).map(l => JSON.parse(l));
const lastMail = to => [...mails()].reverse().find(m => m.to.includes(to));
const EMAIL = `ui${Date.now()}@example.com`, PW1 = "Str0ng-Initial-Pass", PW2 = "Brand-New-Passw0rd";
const results = []; let consoleErrors = [];
async function test(name, fn) { try { await fn(); results.push(["PASS", name]); console.log("PASS", name); } catch (e) { let diag = ""; try { diag = " | URL " + page.url().replace(BASE, "") + " | TEXT: " + (await page.evaluate(() => (document.querySelector("#view") || document.body).innerText)).slice(0, 220).replace(/\n/g, " / "); } catch (_) { } results.push(["FAIL", name, e.message]); console.log("FAIL", name, "->", e.message.split("\n")[0] + diag); } }
const eq = (a, b, m) => { if (a !== b) throw new Error(`${m || "eq"}: got ${JSON.stringify(a)} expected ${JSON.stringify(b)}`); };
const ok = (c, m) => { if (!c) throw new Error(m || "assertion failed"); };

const browser = await puppeteer.launch({ args: [...chromium.args, "--no-sandbox", "--no-proxy-server"], executablePath: await chromium.executablePath(), headless: "shell", defaultViewport: { width: 1280, height: 800 } });
const page = await browser.newPage();
page.on("console", m => { const t = m.text(); if (m.type() === "error" && !t.includes("Failed to load resource")) consoleErrors.push(t); });
page.on("pageerror", e => consoleErrors.push("pageerror: " + e.message));
const body = () => page.evaluate(() => document.body.innerText);
const go = async (hash) => { await page.evaluate(h => { location.hash = h }, hash); await sleep(250); };
const waitText = (t, to = 15000) => page.waitForFunction(t => document.body.innerText.includes(t), { timeout: to }, t);
const typeIn = async (sel, v) => { await page.waitForSelector(sel); await page.$eval(sel, e => { e.value = ""; }); await page.type(sel, v); };
const click = async sel => { await page.waitForSelector(sel); await page.click(sel); };
const clickText = async (tag, text) => { const h = await page.evaluateHandle((tag, text) => [...document.querySelectorAll(tag)].find(e => e.textContent.trim().startsWith(text) && e.offsetParent), tag, text); ok(h.asElement(), `no <${tag}> starting "${text}"`); await h.asElement().click(); };
const hash = () => page.evaluate(() => location.hash);
const shot = n => page.screenshot({ path: `${SHOTS}/${n}.png` });
const overflow = () => page.evaluate(() => ({ over: document.documentElement.scrollWidth - document.documentElement.clientWidth, w: innerWidth }));

// ------------------------------------------------------------------ public pages
await page.goto(BASE + "/", { waitUntil: "domcontentloaded" });
await test("landing renders with Privacy/Terms links in footer", async () => { await waitText("Start Security"); const t = await body(); ok(t.includes("Privacy Policy") && t.includes("Terms"), "footer links"); await shot("01_landing_desktop"); });
await test("Privacy Policy page has required sections + contact", async () => { await go("#/privacy"); await waitText("Privacy Policy"); const t = await body(); for (const s of ["Information we collect", "How we use your email", "How authentication information is protected", "Website scans", "How scan results are stored", "Data retention", "Third-party services", "Deleting your data", "privacy@cyberrakshak.example"]) ok(t.includes(s), "missing: " + s); ok(t.includes("no such claim") || t.includes("we make no such claim"), "must disclaim compliance"); });
await test("Terms page covers acceptable use, authorized scanning, liability, suspension, changes", async () => { await go("#/terms"); await waitText("Terms & Conditions"); const t = await body(); for (const s of ["Acceptable use", "authorized scanning", "Your responsibilities", "Prohibited activities", "Service limitations", "Limitation of liability", "Account suspension", "Changes to the service", "own or for which you have explicit permission"]) ok(t.toLowerCase().includes(s.toLowerCase()), "missing: " + s); });
await test("custom 404 for unknown hash route", async () => { await go("#/does-not-exist"); await waitText("Page not found"); ok((await body()).includes("Return home")); await shot("02_404_desktop"); });
await test("custom 404 for unknown server path (HTTP 404) + return button works", async () => { const r = await page.goto(BASE + "/some/missing/page", { waitUntil: "domcontentloaded" }); eq(r.status(), 404, "http status"); await waitText("Page not found"); await clickText("a", "Return home"); await sleep(400); eq(new URL(page.url()).pathname, "/", "back at root"); await waitText("Start Security"); });
await test("API unknown route returns JSON 404", async () => { const j = await page.evaluate(async () => { const r = await fetch("/api/nope"); return [r.status, await r.json()] }); eq(j[0], 404); eq(j[1].error.code, "NOT_FOUND"); });

// ------------------------------------------------------------------ signup flow
await test("register: invalid email shows inline error, no request sent", async () => { await go("#/register"); await waitText("Create your account"); let calls = 0; const h = r => { if (r.url().includes("request-code")) calls++ }; page.on("request", h); await typeIn("#m", "not-an-email"); await click("#f button:not([type=button])"); await waitText("Enter a valid email address."); await sleep(300); page.off("request", h); eq(calls, 0, "no API call for invalid input"); });
await test("register: send code; resend button is on cooldown", async () => { await typeIn("#m", EMAIL.toUpperCase()); await click("#f button:not([type=button])"); await waitText("Check your email"); await waitText(EMAIL); /* shown lower-cased: the address the server mailed */ const rs = await page.$eval("#rs", b => [b.disabled, b.textContent]); ok(rs[0] && /\(\d+s\)/.test(rs[1]), "resend cooldown: " + rs); ok(lastMail(EMAIL), "mail delivered via SMTP"); });
await test("register: wrong code -> clear error with attempts left; non-digits stripped; short code blocked client-side", async () => { await typeIn("#c", "ab12"); eq(await page.$eval("#c", e => e.value), "12", "sanitised"); await click("#f button:not([type=button])"); await waitText("6-digit code"); const real = lastMail(EMAIL).text.match(/\b(\d{6})\b/)[1]; const wrong = real === "000000" ? "111111" : "000000"; await typeIn("#c", wrong); await click("#f button:not([type=button])"); await waitText("attempts left"); });
await test("register: correct code -> password step", async () => { const code = lastMail(EMAIL).text.match(/\b(\d{6})\b/)[1]; await typeIn("#c", code); await click("#f button:not([type=button])"); await waitText("Almost done"); await shot("03_register_step3_desktop"); });
await test("register: weak password / mismatch / no terms / bad name all blocked with specific messages", async () => {
  await click("#f button:not([type=button])"); await waitText("Enter your name."); await typeIn("#n", "<b>Eve</b>"); await typeIn("#p", "weak"); await typeIn("#p2", "weak2"); await click("#f button:not([type=button])"); const t = await body();
  ok(t.includes("Use letters, spaces"), "name rule"); ok(t.includes("Password needs"), "pw rule"); ok(t.includes("do not match"), "mismatch"); ok(t.includes("must accept the Terms"), "terms");
  const rules = await page.$$eval("#rules li", l => l.map(x => x.className)); ok(rules.length === 6, "live checklist");
  await typeIn("#n", "Ui Tester"); await typeIn("#p", PW1); await typeIn("#p2", PW1); const lv = await page.$eval("#meter", m => m.className); eq(lv, "meter l4", "strength meter full"); });
await test("register: submit shows loading state, blocks double-submit, creates account -> onboarding", async () => {
  let calls = 0; await page.setRequestInterception(true); const h = r => { if (r.url().includes("signup/complete")) { calls++; setTimeout(() => r.continue(), 900) } else r.continue() }; page.on("request", h);
  await click("#tc"); await page.click("#f button:not([type=button])"); await page.click("#f button:not([type=button])").catch(() => { }); await sleep(250);
  const st = await page.$eval("#f button:not([type=button])", b => [b.disabled, b.getAttribute("aria-busy"), !!b.querySelector(".spin"), b.textContent.trim()]); ok(st[0] && st[1] === "true" && st[2], "loading state: " + st);
  await page.keyboard.press("Enter").catch(() => { }); await page.waitForFunction(() => location.hash === "#/onboarding", { timeout: 15000 });
  page.off("request", h); await page.setRequestInterception(false); eq(calls, 1, "exactly one request despite repeated clicks"); });
await test("session cookie is HttpOnly and not readable by JS; no token in storage", async () => { eq(await page.evaluate(() => document.cookie), "", "document.cookie empty"); const ls = await page.evaluate(() => JSON.stringify(localStorage) + JSON.stringify(sessionStorage)); ok(!/token|session|csrf/i.test(ls), "storage clean: " + ls); const ck = await page.cookies(); const s = ck.find(c => c.name === "cr_session"); ok(s && s.httpOnly && s.sameSite === "Strict", "cookie flags " + JSON.stringify(s)); });

// ------------------------------------------------------------------ onboarding
await test("onboarding: 6 steps, risk legend, back/next, finish -> dashboard", async () => {
  await waitText("Welcome to CyberRakshak, Ui!"); await shot("04_onboarding_desktop"); const seen = [];
  for (let i = 0; i < 5; i++) { seen.push((await page.$eval(".onb h2", e => e.textContent))); await click("#nx"); await sleep(120); }
  const t = await body(); ok(t.includes("You\u2019re ready"), "last step"); ok(seen.includes("Reading the risk indicators") && seen.includes("Scanning your first domain") && seen.includes("Understanding findings and fixes"), seen.join("|"));
  await go("#/dashboard"); await go("#/onboarding"); await sleep(300); await page.waitForSelector("#nx"); for (let i = 0; i < 3; i++) await click("#nx"); const t4 = await body(); ok(t4.includes("Green") && t4.includes("Safe") && t4.includes("Yellow") && t4.includes("Needs attention") && t4.includes("Red") && t4.includes("Critical"), "legend");
  await click("#bk"); eq(await page.$eval(".onb h2", e => e.textContent), "Scanning your first domain", "back works");
  for (let i = 0; i < 3; i++) await click("#nx"); await click("#fin"); await page.waitForFunction(() => location.hash === "#/dashboard", { timeout: 8000 }); });
await test("onboarding: can be skipped and revisited from sidebar", async () => { await page.reload({ waitUntil: "domcontentloaded" }); await waitText("Dashboard"); await clickText("a", "Guide"); await page.waitForSelector("#sk2"); await click("#sk2"); await page.waitForFunction(() => location.hash === "#/dashboard", { timeout: 8000 }); });
await test("onboarding is not forced again after completion", async () => { await page.goto(BASE + "/#/dashboard", { waitUntil: "domcontentloaded" }); await sleep(500); eq(await hash(), "#/dashboard"); });

// ------------------------------------------------------------------ empty states
await test("empty states: dashboard, targets, history, reports, notifications(with welcome)", async () => {
  await go("#/dashboard"); await waitText("No assessments yet"); ok((await body()).includes("Start Assessment"), "dashboard action");
  await go("#/targets"); await waitText("No targets yet"); ok((await body()).includes("Start an assessment"));
  await go("#/history"); await waitText("No scan history yet");
  await go("#/reports"); await waitText("No reports yet");
  await go("#/notifications"); await waitText("Welcome to CyberRakshak"); await shot("05_notifications_desktop"); });

// ------------------------------------------------------------------ scan form validation + real scan
await test("scan form: invalid domains and missing authorization are rejected client-side with clear messages", async () => {
  await go("#/scan"); await waitText("New assessment");
  for (const [v, msg] of [["not a domain", "valid public domain"], ["localhost", "valid public domain"], ["127.0.0.1", "valid public domain"], ["", "Enter a domain"]]) { await typeIn("#d", v); await click("#go"); await waitText(msg); }
  await typeIn("#d", "github.com"); await click("#go"); await waitText("confirm you are authorized"); });
await test("scan: real scan of github.com through the UI shows progress then full results", async () => {
  await typeIn("#d", "https://GitHub.com/anything?x=1"); await click("#a"); await click("#go"); await page.waitForFunction(() => location.hash.startsWith("#/scan/"), { timeout: 15000 });
  await waitText("Assessment in progress", 20000).catch(() => { });
  await waitText("Category scores", 150000); const t = await body(); ok(t.includes("github.com") && t.includes("Findings"), "result content"); await shot("06_result_desktop"); });
await test("result: PDF download button shows loading and returns a real PDF", async () => {
  const resp = page.waitForResponse(r => /\/api\/reports\/\d+\/download/.test(r.url()), { timeout: 30000 }); await click("#pdf"); const r = await resp; eq(r.status(), 200); ok((r.headers()["content-type"] || "").includes("pdf"), "content-type"); });
await test("notifications: scan-complete notification + unread badge; mark all read", async () => {
  await go("#/notifications"); await waitText("Assessment completed"); ok(await page.$(".side .nb"), "badge present"); await clickText("button", "Mark all as read"); await sleep(600); eq(await page.$(".side .nb"), null, "badge cleared"); });
await test("history/targets/reports now populated; dashboard shows score", async () => { await go("#/history"); await waitText("Security score over time"); await go("#/targets"); await waitText("github.com"); await go("#/reports"); await waitText("READY"); await go("#/dashboard"); await waitText("Security score"); });

// ------------------------------------------------------------------ errors
await test("network failure shows friendly message (no stack/internals)", async () => {
  await clickText("button", "Logout"); await waitText("signed out"); await go("#/login"); await page.setRequestInterception(true); const h = r => r.url().includes("/api/auth/login") ? r.abort("failed") : r.continue(); page.on("request", h);
  await typeIn("#m", EMAIL); await typeIn("#p", "x"); await click("#f button:not([type=button])"); await waitText("can\u2019t reach the server"); page.off("request", h); await page.setRequestInterception(false); const t = await body(); ok(!/TypeError|Failed to fetch|stack/i.test(t)); });
await test("login: wrong password -> generic message; empty fields -> inline errors", async () => { await typeIn("#m", EMAIL); await typeIn("#p", "Wrong-password-1"); await click("#f button:not([type=button])"); await waitText("Incorrect email or password."); await typeIn("#m", ""); await typeIn("#p", ""); await click("#f button:not([type=button])"); await waitText("Enter your password."); });
await test("rate limiting: repeated failed logins -> friendly 429 message with countdown", async () => {
  const ghost = `ghost${Date.now()}@example.com`; await typeIn("#m", ghost); let seen = false;
  for (let i = 0; i < 12 && !seen; i++) { await typeIn("#p", "Wrong-password-" + i); await click("#f button:not([type=button])"); await sleep(350); seen = (await body()).includes("Too many attempts"); }
  ok(seen, "never saw rate-limit message"); const b = await page.$eval("#f button:not([type=button])", x => [x.disabled, x.textContent]); ok(b[0] && /\(\d+s\)/.test(b[1]), "button locked with countdown: " + b); await shot("07_ratelimit_desktop"); });
await test("unauthorized: protected routes redirect to login; API returns 401 JSON", async () => { await page.goto(BASE + "/#/dashboard", { waitUntil: "domcontentloaded" }); await waitText("Welcome back"); ok((await body()).includes("Please sign in to continue")); const r = await page.evaluate(async () => { const x = await fetch("/api/dashboard"); return [x.status, (await x.json()).error.code] }); eq(r[0], 401); eq(r[1], "UNAUTHORIZED"); });

// ------------------------------------------------------------------ password reset (uses a fresh IP bucket window: wait out the login limiter via different account)
await test("forgot password: identical generic response for known and unknown email", async () => {
  await go("#/forgot"); await waitText("Reset your password"); await typeIn("#m", `nobody${Date.now()}@example.com`); await click("#f button:not([type=button])"); await waitText("If an account exists"); const a = (await body()).split("\n").find(l => l.includes("If an account exists"));
  await go("#/login"); await go("#/forgot"); await sleep(300); await typeIn("#m", EMAIL); await click("#f button:not([type=button])"); await waitText("If an account exists"); const b = (await body()).split("\n").find(l => l.includes("If an account exists")); eq(a, b, "same message"); });
let resetToken;
await test("reset link: token removed from URL, weak/mismatch rejected, success signs in with new password, link is single-use", async () => {
  await sleep(1500); const m = lastMail(EMAIL); ok(m && m.subject.includes("Reset"), "reset email delivered"); resetToken = m.text.match(/token=([\w-]+)/)[1];
  await page.goto(`${BASE}/#/reset?token=${resetToken}`, { waitUntil: "domcontentloaded" }); await waitText("Choose a new password"); ok(!(await hash()).includes(resetToken) && !page.url().includes(resetToken), "token still in URL: " + page.url());
  await typeIn("#p", "weak"); await typeIn("#p2", "weak"); await click("#f button:not([type=button])"); await waitText("Password needs"); await typeIn("#p", PW2); await typeIn("#p2", PW2 + "x"); await click("#f button:not([type=button])"); await waitText("do not match");
  await typeIn("#p2", PW2); await click("#f button:not([type=button])"); await waitText("Welcome back"); ok((await body()).includes("Password updated"), "success flash");
  await page.goto(`${BASE}/#/reset?token=${resetToken}`, { waitUntil: "domcontentloaded" }); await typeIn("#p", PW2); await typeIn("#p2", PW2); await click("#f button:not([type=button])"); await waitText("invalid or has already been used"); });
await test("login with OLD password fails, NEW password works", async () => { await go("#/login"); await waitText("Welcome back"); await typeIn("#m", EMAIL); await typeIn("#p", PW1); await click("#f button:not([type=button])"); await waitText("Incorrect email or password."); await typeIn("#p", PW2); await click("#f button:not([type=button])"); await page.waitForFunction(() => location.hash === "#/dashboard", { timeout: 10000 }); });

// ------------------------------------------------------------------ responsive: overflow at 3 sizes on every page
const VIEWS = { phone: { width: 375, height: 667, isMobile: true, hasTouch: true, deviceScaleFactor: 2 }, tablet: { width: 768, height: 1024, isMobile: true, hasTouch: true }, desktop: { width: 1280, height: 800 } };
const sid = await page.evaluate(async () => (await (await fetch("/api/scans")).json()).data[0].id);
const PAGES = ["#/", "#/login", "#/register", "#/forgot", "#/privacy", "#/terms", "#/help", "#/demo", "#/dashboard", "#/scan", `#/scan/${sid}`, "#/targets", "#/reports", "#/history", "#/notifications", "#/profile", "#/settings", "#/does-not-exist"];
for (const [name, vp] of Object.entries(VIEWS)) {
  await test(`responsive/${name}: no horizontal overflow on any of ${PAGES.length} pages`, async () => {
    await page.setViewport(vp); const bad = [];
    for (const h of PAGES) { await go(h); await sleep(h.includes("/scan/") || h === "#/demo" ? 1500 : 450); const o = await overflow(); if (o.over > 1) bad.push(`${h}: +${o.over}px @${o.w}`); const eb = await page.$eval(".err", e => e.innerText.slice(0, 70)).catch(() => null); if (eb) bad.push(`${h}: ERROR BANNER "${eb}" (test not seeing real content)`); }
    ok(!bad.length, bad.join("; ")); });
}
await page.setViewport(VIEWS.phone);
await test("phone: sidebar hidden by default, hamburger opens drawer + backdrop, link closes it", async () => {
  await go("#/dashboard"); await sleep(400); const closed = await page.$eval("#sd", e => e.getBoundingClientRect().right <= 0); ok(closed, "drawer off-screen"); await click("#mb"); await sleep(400); ok(await page.$eval("#sd", e => e.getBoundingClientRect().left >= 0), "drawer open"); eq(await page.$eval("#mb", e => e.getAttribute("aria-expanded")), "true"); await shot("08_phone_drawer");
  await page.mouse.click(360, 640); await sleep(300); ok(await page.$eval("#sd", e => e.getBoundingClientRect().right <= 0), "backdrop click closes drawer"); await click("#mb"); await sleep(300); await clickText("a", "My Targets"); await sleep(400); ok(await page.$eval("#sd", e => e.getBoundingClientRect().right <= 0), "closed after nav"); });
await test("phone: tables turn into stacked cards; touch targets >= 40px; inputs 16px (no iOS zoom)", async () => {
  await go("#/reports"); await page.waitForSelector("table.rt td", { timeout: 15000 }); const d = await page.$eval("table.rt td", e => getComputedStyle(e).display); eq(d, "flex", "td stacked"); ok(await page.$eval("table.rt td", e => e.dataset.l), "data-l label"); await shot("09_phone_reports");
  const small = await page.$$eval(".btn", bs => bs.filter(b => b.offsetParent).map(b => [b.textContent.trim(), Math.round(b.getBoundingClientRect().height)]).filter(x => x[1] < 40)); ok(!small.length, "small tap targets: " + JSON.stringify(small));
  await go("#/settings"); await sleep(400); const fs16 = await page.$$eval("input,select", is => is.filter(i => i.offsetParent && i.type !== "checkbox").map(i => parseFloat(getComputedStyle(i).fontSize)).every(f => f >= 16)); ok(fs16, "inputs < 16px"); });
await test("phone: result page and onboarding render without overflow (screenshots)", async () => { await go(`#/scan/${sid}`); await waitText("Category scores"); await sleep(400); await shot("10_phone_result"); await go("#/onboarding"); await sleep(400); await shot("11_phone_onboarding"); await go("#/register"); await sleep(400); await shot("12_phone_register"); });

// ------------------------------------------------------------------ account deletion (last)
await page.setViewport(VIEWS.desktop); await sleep(2000);   // switching from isMobile emulation reloads the page
await test("settings: change password validates + works", async () => { await go("#/settings"); await waitText("Delete account"); await typeIn("#cp", PW2); await typeIn("#np", "Another-Passw0rd-1"); await typeIn("#np2", "nope"); await click("#cf button:not([type=button])"); await waitText("do not match"); await typeIn("#np2", "Another-Passw0rd-1"); await click("#cf button:not([type=button])"); await waitText("Password changed."); });
await test("delete account: requires typing DELETE + correct password; really deletes; email can't log in; session gone", async () => {
  await clickText("button", "Delete my account"); await page.waitForSelector("#df"); ok(await page.$eval("#dgo", b => b.disabled), "disabled until DELETE typed"); await typeIn("#dp", "wrong-password"); await typeIn("#dc", "DELETE"); await click("#dgo"); await waitText("Password is incorrect.");
  await typeIn("#dp", "Another-Passw0rd-1"); await click("#dgo"); await waitText("Your account has been deleted"); await shot("13_deleted");
  const r = await page.evaluate(async () => (await fetch("/api/me")).status); eq(r, 401); await go("#/login"); await waitText("Welcome back"); await typeIn("#m", EMAIL); await typeIn("#p", "Another-Passw0rd-1"); await click("#f button:not([type=button])"); await waitText("Incorrect email or password."); });
await test("no console errors / CSP violations during the whole run", async () => { ok(!consoleErrors.length, consoleErrors.slice(0, 5).join(" | ")); });
await browser.close();
fs.writeFileSync("/tmp/ui/results.json", JSON.stringify(results, null, 1));
const f = results.filter(r => r[0] === "FAIL"); console.log(`\n${results.length - f.length}/${results.length} UI tests passed`); process.exit(f.length ? 1 : 0);
