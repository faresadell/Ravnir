// Records the product walkthrough used on the website: a REAL session in the Ravnir console against a REAL stack started by
// scripts/e2e_web.sh (E2E_SCRIPT=apps/web/e2e/demo.record.mjs scripts/record_demo.sh). Nothing is mocked or staged: the case is
// created, SYNTHETIC evidence (scripts/synthetic_evidence.py) is ingested and hashed, and the investigation runs on the engine runner.
// Output (E2E_SHOTS): demo.webm (raw screen recording) and tour-*.png (viewport screenshots for the interactive tour).
import { createRequire } from "node:module";
import { readFileSync, mkdirSync, renameSync, readdirSync } from "node:fs";
import path from "node:path";

const require = createRequire(import.meta.url);
let playwright;
try {
  playwright = require("playwright");
} catch {
  playwright = require(path.join(process.env.E2E_PLAYWRIGHT_DIR || "/opt/node-tools/node_modules", "playwright"));
}

const BASE = process.env.E2E_BASE || "http://127.0.0.1:13000";
const USER = process.env.E2E_EXAMINER_USER || "e2e-examiner";
const PW = readFileSync(process.env.E2E_EXAMINER_PW_FILE, "utf8").trim();
const EVIDENCE = process.env.E2E_EVIDENCE_DIR;
const OUT = process.env.E2E_SHOTS || path.resolve("demo-out");
const RAW = path.join(OUT, "raw");
mkdirSync(RAW, { recursive: true });
const W = 1440, H = 900;

const browser = await playwright.chromium.launch(process.env.E2E_CHROMIUM ? { executablePath: process.env.E2E_CHROMIUM } : {});
const ctx = await browser.newContext({ viewport: { width: W, height: H }, recordVideo: { dir: RAW, size: { width: W, height: H } } });
// A visible pointer, so viewers can follow what is clicked (the recording does not show the system cursor).
await ctx.addInitScript(() => {
  addEventListener("DOMContentLoaded", () => {
    const c = document.createElement("div");
    Object.assign(c.style, { position: "fixed", left: "0", top: "0", width: "22px", height: "22px", marginLeft: "-11px", marginTop: "-11px",
      borderRadius: "50%", background: "rgba(227,20,27,.35)", border: "2px solid #e3141b", zIndex: "2147483647", pointerEvents: "none",
      transition: "transform .12s ease", transform: `translate(${window.__cx || 720}px, ${window.__cy || 450}px)` });
    document.body.appendChild(c);
    addEventListener("mousemove", (e) => { window.__cx = e.clientX; window.__cy = e.clientY; c.style.transform = `translate(${e.clientX}px, ${e.clientY}px)`; });
    addEventListener("mousedown", () => (c.style.background = "rgba(227,20,27,.8)"));
    addEventListener("mouseup", () => (c.style.background = "rgba(227,20,27,.35)"));
  });
});
const page = await ctx.newPage();
const pause = (ms) => page.waitForTimeout(ms);
let last = { x: W / 2, y: H / 2 };

async function point(loc) {
  await loc.scrollIntoViewIfNeeded();
  const b = await loc.boundingBox();
  const x = b.x + Math.min(b.width / 2, 60), y = b.y + b.height / 2;
  await page.mouse.move(x, y, { steps: Math.max(12, Math.round(Math.hypot(x - last.x, y - last.y) / 18)) });
  last = { x, y };
  await pause(250);
}
async function click(loc) {
  await point(loc);
  await loc.click();
}
async function type(loc, text) {
  await click(loc);
  await loc.pressSequentially(text, { delay: 38 });
}
async function scrollBy(dy, steps = 30) {
  for (let i = 0; i < steps; i++) {
    await page.mouse.wheel(0, dy / steps);
    await pause(22);
  }
}
let n = 0;
async function tour(name) {
  await pause(400);
  await page.screenshot({ path: path.join(OUT, `tour-${String(++n).padStart(2, "0")}-${name}.png`) });
}

// 1. Sign in
await page.goto(`${BASE}/login`);
await pause(900);
await type(page.getByLabel("Username"), USER);
await type(page.getByLabel("Password"), PW.slice(0, 1));
await page.getByLabel("Password").fill(PW);                      // the rest is filled at once; the field is masked either way
await click(page.getByRole("button", { name: /sign in/i }));
await page.waitForURL((u) => !u.pathname.startsWith("/login"), { timeout: 15000 });
await page.getByRole("heading", { level: 1 }).waitFor();
await pause(1500);
await tour("dashboard");

// 2. New case
await click(page.getByRole("link", { name: "Cases" }).first());
await page.waitForURL(/\/cases$/);
await pause(700);
await click(page.getByRole("button", { name: "New case" }).first());
await type(page.getByLabel("Case name"), "IR-2041 Suspicious PowerShell on a finance laptop");
await type(page.getByLabel("Description"), "Walkthrough recorded with synthetic evidence.");
await click(page.getByRole("button", { name: "Create case" }));
await page.waitForURL(/\/cases\/[^/]+$/, { timeout: 15000 });
const caseUrl = page.url();
await pause(1400);

// 3. Ingest evidence: hashed while it streams in, original stored read-only
await click(page.getByRole("link", { name: /^Evidence/ }).first());
await page.waitForURL(/\/evidence$/);
for (const f of ["synthetic-sysmon.evtx", "synthetic-auth.log", "synthetic-injector.exe"]) {
  if ((await page.getByLabel("Evidence file").count()) === 0) await click(page.getByRole("button", { name: "Add evidence" }));
  await page.getByLabel("Evidence file").setInputFiles(path.join(EVIDENCE, f));
  await pause(500);
  await click(page.getByRole("button", { name: "Ingest evidence" }));
  await page.getByRole("link", { name: f }).first().waitFor({ timeout: 20000 });
  await pause(700);
}
await pause(1000);
await tour("evidence");

// 4. Integrity check on one item
await click(page.getByRole("link", { name: "synthetic-sysmon.evtx" }).first());
await page.waitForURL(/\/evidence\/[^/]+$/);
await pause(900);
await click(page.getByRole("button", { name: /Re-verify|Verify integrity/ }).first());
await page.getByText(/intact|verified|match/i).first().waitFor({ timeout: 15000 });
await pause(1600);
await tour("integrity");

// 5. Run an investigation over everything
await page.goto(`${caseUrl}/investigations`);
await pause(900);
for (const f of ["synthetic-sysmon.evtx", "synthetic-auth.log", "synthetic-injector.exe"]) {
  await click(page.getByRole("checkbox", { name: f }));
}
await click(page.getByRole("button", { name: "Run investigation" }));
await page.waitForURL(/\/investigations\/[^/]+$/, { timeout: 15000 });
const invId = page.url().split("/").pop();
const deadline = Date.now() + 240000;
for (;;) {
  const j = await page.evaluate(async (u) => (await fetch(u, { credentials: "same-origin", cache: "no-store" })).json(), `${BASE}/api/v1/engine/requests/${invId}`);
  if (["completed", "failed", "cancelled"].includes(j.status)) break;
  if (Date.now() > deadline) throw new Error("runner timed out");
  await pause(1500);
}
await page.reload();
await page.getByText("completed").first().waitFor();
await pause(1500);
await tour("investigation");

// 6. Detections: Sigma and static executable analysis
await click(page.getByRole("tab", { name: /Detections/ }));
await page.getByText("PowerShell started with an encoded command").first().waitFor({ timeout: 10000 });
await pause(800);
await scrollBy(420);
await pause(1200);
await tour("detections");
await scrollBy(-420);

// 7. Findings, each with its basis
await click(page.getByRole("tab", { name: /^Findings/ }));
await pause(900);
const first = page.locator(".card button[aria-expanded]").first();
if (await first.count()) await click(first);
await pause(1600);
await tour("findings");

// 8. Timeline
await click(page.getByRole("tab", { name: /^Timeline/ }));
await pause(1800);
await tour("timeline");

// 9. Report with its SHA-256
await click(page.getByRole("tab", { name: /^Report/ }));
await page.getByText("Report SHA-256").waitFor({ timeout: 15000 });
await pause(1000);
await tour("report");
await scrollBy(700, 50);
await pause(1200);

// 10. Threat hunting and incidents
await click(page.getByRole("link", { name: "Threat hunting" }).first());
await pause(1800);
await tour("hunting");
await click(page.getByRole("link", { name: "Incidents" }).first());
await pause(1800);
await tour("incidents");

const video = page.video();
await ctx.close();
await browser.close();
renameSync(await video.path(), path.join(OUT, "demo.webm"));
console.log("recorded", readdirSync(OUT).join(" "));
