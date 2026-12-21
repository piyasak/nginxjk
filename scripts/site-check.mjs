#!/usr/bin/env node
// Browser check for the static landing page in site/.
// Serves site/ on 127.0.0.1 (random port), opens it in Chromium at desktop and
// phone sizes in English and Thai, and fails on: console errors, page errors,
// requests to any other host, HTTP errors, broken images, horizontal overflow,
// missing Thai strings, a broken copy button, a language choice that is not
// kept, or coffee buttons that don't match the username setting (shown only for
// a valid username, hidden with no link when it is blank or invalid).
// Usage: node scripts/site-check.mjs [screenshot-dir]
import { createRequire } from 'node:module';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const root = path.join(repo, 'site');
const { chromium, devices } = createRequire(path.join(repo, 'frontend', 'package.json'))('@playwright/test');
const shots = process.argv[2];
if (shots) fs.mkdirSync(shots, { recursive: true });

const TYPES = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.webp': 'image/webp', '.svg': 'image/svg+xml' };
let coffeeOverride = null; // when set, app.js is served with this username
const COFFEE_SETTING = /buyMeACoffee: '([^'\\]*)',/;
const configured = fs.readFileSync(path.join(root, 'app.js'), 'utf8').match(COFFEE_SETTING);
if (!configured) throw new Error('buyMeACoffee setting not found in site/app.js');
const configuredHref = /^[A-Za-z0-9_-]{1,64}$/.test(configured[1].trim())
  ? `https://www.buymeacoffee.com/${configured[1].trim()}`
  : null;

const server = http.createServer((req, res) => {
  const rel = decodeURIComponent(new URL(req.url, 'http://x').pathname).replace(/\/$/, '/index.html');
  const file = path.join(root, path.normalize(rel));
  if (!file.startsWith(root + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    res.writeHead(404);
    res.end();
    return;
  }
  let body = fs.readFileSync(file);
  if (coffeeOverride !== null && rel === '/app.js') {
    body = body.toString().replace(COFFEE_SETTING, `buyMeACoffee: ${JSON.stringify(coffeeOverride)},`);
  }
  res.writeHead(200, { 'content-type': TYPES[path.extname(file)] ?? 'application/octet-stream' });
  res.end(body);
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await chromium.launch();
const problems = [];

// Every data-i18n key on the page must have a Thai string.
{
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
  const th = new Set([...js.matchAll(/^ {2}'([^']+)':/gm)].map((m) => m[1]));
  for (const m of html.matchAll(/data-i18n(?:-alt)?="([^"]+)"/g)) if (!th.has(m[1])) problems.push(`missing Thai string: ${m[1]}`);
}

async function visit(name, contextOptions, act) {
  const context = await browser.newContext(contextOptions);
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: base.slice(0, -1) });
  const page = await context.newPage();
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`${name}: console ${m.type()}: ${m.text()}`); });
  page.on('pageerror', (e) => problems.push(`${name}: page error: ${e.message}`));
  page.on('request', (r) => { if (!r.url().startsWith(base)) problems.push(`${name}: request to another host: ${r.url()}`); });
  page.on('response', (r) => { if (r.status() >= 400) problems.push(`${name}: HTTP ${r.status()} ${r.url()}`); });
  await page.goto(base, { waitUntil: 'networkidle' });
  const result = act ? await act(page) : undefined;
  await page.evaluate(() => { for (const img of document.images) img.loading = 'eager'; });
  await page.waitForLoadState('networkidle');
  const info = await page.evaluate(() => ({
    lang: document.documentElement.lang,
    // Phone emulation widens the layout viewport to fit content, so compare with the screen.
    overflow: Math.max(document.documentElement.scrollWidth, window.innerWidth) > screen.width,
    broken: [...document.images].filter((i) => i.complete && i.naturalWidth === 0).map((i) => i.getAttribute('src')),
    coffee: [...document.querySelectorAll('.js-coffee')].map((a) => ({ shown: a.offsetParent !== null, href: a.getAttribute('href') })),
  }));
  if (info.overflow) problems.push(`${name}: page is wider than the screen`);
  if (info.broken.length) problems.push(`${name}: broken images ${info.broken.join(', ')}`);
  if (shots) await page.screenshot({ path: path.join(shots, `${name}.png`), fullPage: true });
  await context.close();
  console.log(`${name}: lang=${info.lang}`);
  return { info, result };
}

const desktop = { viewport: { width: 1360, height: 900 }, deviceScaleFactor: 1 };

const en = await visit('desktop-en', { ...desktop, locale: 'en-US' }, async (page) => {
  await page.click('#top .copy');
  return page.evaluate(() => navigator.clipboard.readText());
});
if (en.info.lang !== 'en') problems.push('desktop-en: expected English for an English browser');
if (!String(en.result).endsWith('./install.sh')) problems.push(`copy button copied ${JSON.stringify(en.result)}`);
if (en.info.coffee.length !== 2 || en.info.coffee.some((c) => c.shown !== Boolean(configuredHref) || c.href !== configuredHref)) {
  problems.push(`coffee buttons ${JSON.stringify(en.info.coffee)} don't match the setting (expected ${configuredHref})`);
}

const sw = await visit('desktop-th', { ...desktop, locale: 'en-US' }, (page) => page.click('[data-lang="th"]'));
if (sw.info.lang !== 'th') problems.push('desktop-th: the switch did not change the language');

const auto = await visit('phone-th', { ...devices['Pixel 7'], locale: 'th-TH' });
if (auto.info.lang !== 'th') problems.push('phone-th: expected Thai for a Thai browser');
await visit('phone-en', { ...devices['iPhone 13'], locale: 'en-GB' });

{
  const context = await browser.newContext({ locale: 'th-TH' });
  const page = await context.newPage();
  await page.goto(base);
  await page.click('[data-lang="en"]');
  await page.reload();
  if ((await page.evaluate(() => document.documentElement.lang)) !== 'en') problems.push('language choice was not kept after reload');
  await context.close();
}

for (const [user, href] of [['example_user', 'https://www.buymeacoffee.com/example_user'], ['', null], ['bad/name', null], ['x" onclick="y', null]]) {
  coffeeOverride = user;
  const { info } = await visit(`coffee-${href ? 'set' : 'invalid'}`, { ...desktop, locale: 'en-US' });
  const ok = info.coffee.length === 2 && info.coffee.every((c) => c.shown === Boolean(href) && c.href === href);
  if (!ok) problems.push(`coffee setting ${JSON.stringify(user)} gave ${JSON.stringify(info.coffee)}`);
}
coffeeOverride = null;

await browser.close();
server.close();
if (problems.length) {
  console.error(`site check failed:\n- ${problems.join('\n- ')}`);
  process.exit(1);
}
console.log('site check passed');
