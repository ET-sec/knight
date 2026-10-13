// Renders docs/diagrams/src/*.html to PNG (2x) and a combined PDF.
// Usage: node scripts/render-diagrams.mjs
import { chromium } from 'playwright';
import { readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const root = resolve(new URL('..', import.meta.url).pathname);
const src = join(root, 'docs/diagrams/src');
const out = join(root, 'docs/diagrams');
const pages = readdirSync(src).filter(f => f.endsWith('.html')).sort();

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1600, height: 900 }, deviceScaleFactor: 2 });
for (const f of pages) {
  const page = await ctx.newPage();
  await page.goto(pathToFileURL(join(src, f)).href, { waitUntil: 'networkidle' });
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: join(out, f.replace('.html', '.png')), fullPage: true });
  await page.close();
  console.log('rendered', f);
}
// Combined PDF: one diagram per page, sized to each diagram.
const pdfPage = await (await browser.newContext()).newPage();
const parts = [];
for (const f of pages) {
  await pdfPage.goto(pathToFileURL(join(src, f)).href, { waitUntil: 'networkidle' });
  await pdfPage.evaluate(() => document.fonts.ready);
  const h = await pdfPage.evaluate(() => document.body.scrollHeight);
  parts.push({ f, h });
}
const html = parts.map(p => `<iframe src="${pathToFileURL(join(src, p.f)).href}" style="width:1600px;height:${p.h}px;border:0;display:block;page-break-after:always"></iframe>`).join('');
await pdfPage.setContent(`<html><body style="margin:0;background:#0a0d0b">${html}</body></html>`, { waitUntil: 'networkidle' });
await pdfPage.waitForTimeout(1500);
await pdfPage.pdf({ path: join(out, 'knight-overview.pdf'), width: '1600px', height: `${Math.max(...parts.map(p => p.h))}px`, printBackground: true });
await browser.close();
console.log('pdf done');
