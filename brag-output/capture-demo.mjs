import { chromium } from 'playwright';
import { fileURLToPath } from 'node:url';

const base = 'http://127.0.0.1:5174';
const screenshotDir = fileURLToPath(new URL('./composition/assets/screens/', import.meta.url));
const when = '2026-10-30T16:20:00.000Z';
const domains = [
  { domain: 'trabalho.example', queries: 1834, blocked: 0, lastSeen: when },
  { domain: 'projetos.example', queries: 1246, blocked: 0, lastSeen: when },
  { domain: 'midia.example', queries: 832, blocked: 0, lastSeen: when },
  { domain: 'servicos.example', queries: 481, blocked: 0, lastSeen: when },
  { domain: 'noticias.example', queries: 276, blocked: 0, lastSeen: when },
  { domain: 'anuncios.example', queries: 212, blocked: 212, lastSeen: when },
];
let blockConfirmed = false;
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
await page.addInitScript(() => localStorage.setItem('corz-theme', 'light'));
await page.route('**/api/**', async (route) => {
  const url = new URL(route.request().url());
  const path = url.pathname.replace(/^\/api/, '');
  const method = route.request().method();
  let data;
  if (path === '/session') data = { user: { name: 'Equipe Exemplo', role: 'admin' }, csrfToken: 'demo' };
  else if (path === '/status') data = { resolver: { connected: true, protectionEnabled: true }, sync: { complete: true, running: false, lastSuccess: when, gaps: [] }, retentionDays: 90 };
  else if (path === '/clients') data = { items: [{ id: 'estacao-01', name: 'Estação 01' }, { id: 'estacao-02', name: 'Estação 02' }, { id: 'notebook-01', name: 'Notebook 01' }] };
  else if (path === '/blocks' && method === 'POST') { blockConfirmed = true; data = { confirmed: true }; }
  else if (path === '/blocks') data = { items: blockConfirmed ? [{ domain: 'midia.example', rule: '||midia.example^', createdBy: 'Equipe Exemplo', createdAt: when }] : [], stale: false };
  else if (path === '/audit') data = { items: [] };
  else if (path === '/overview') data = { totals: { queries: 4881, blocked: 212, domains: 78, clients: 12 }, topDomains: domains, topBlocked: [], series: [] };
  else if (path === '/domains') data = { items: domains.map((item) => ({ ...item, isBlocked: blockConfirmed && item.domain === 'midia.example' })), total: domains.length, page: 1, pageSize: 20 };
  else if (path === '/site-clients') data = { domain: 'trabalho.example', totals: { queries: 1834, clients: 3 }, items: [
    { id: 'estacao-01', name: 'Estação 01', queries: 842, blocked: 0, lastSeen: when },
    { id: 'estacao-02', name: 'Estação 02', queries: 617, blocked: 0, lastSeen: when },
    { id: 'notebook-01', name: 'Notebook 01', queries: 375, blocked: 0, lastSeen: when },
  ] };
  else data = {};
  await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(data) });
});
await page.goto(`${base}/#dashboard`, { waitUntil: 'networkidle' });
await page.locator('.site-card').first().waitFor();
await page.screenshot({ path: `${screenshotDir}/dashboard.png` });
await page.goto(`${base}/#site?domain=trabalho.example&range=24h`, { waitUntil: 'networkidle' });
await page.locator('.site-summary-domain').waitFor();
await page.screenshot({ path: `${screenshotDir}/site.png` });
await page.goto(`${base}/#overview`, { waitUntil: 'networkidle' });
await page.locator('.concise-ranking tbody tr').first().waitFor();
await page.screenshot({ path: `${screenshotDir}/ranking.png` });
await page.locator('.concise-ranking tbody tr').filter({ hasText: 'midia.example' }).getByRole('button', { name: 'Bloquear' }).click();
await page.getByRole('dialog').waitFor();
await page.screenshot({ path: `${screenshotDir}/confirmar.png` });
await page.getByRole('dialog').getByRole('button', { name: 'Bloquear', exact: true }).click();
await page.getByRole('status').filter({ hasText: 'midia.example bloqueado' }).waitFor();
await page.screenshot({ path: `${screenshotDir}/bloqueado.png` });
await browser.close();
