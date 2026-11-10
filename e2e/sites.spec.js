import { test, expect } from '@playwright/test';

const domains = Array.from({ length: 10 }, (_, index) => ({ domain: `site${index + 1}.test`, queries: 1000 - index * 10, blocked: index === 1 ? 4 : 0, lastSeen: '2026-10-28T17:32:00.000Z' }));
const devices = [
  { id: '192.168.112.20', name: 'Ana', queries: 812, blocked: 0, lastSeen: '2026-10-28T17:32:00.000Z' },
  { id: '192.168.112.31', name: 'TV Sala', queries: 301, blocked: 4, lastSeen: '2026-10-28T16:05:00.000Z' },
];

async function mock(page, { role = 'viewer' } = {}) {
  const requests = { overview: [], siteClients: [] };
  await page.route('**/api/**', async route => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/overview') requests.overview.push(url.searchParams);
    if (url.pathname === '/api/site-clients') requests.siteClients.push(url.searchParams);
    const domain = url.searchParams.get('domain');
    const data = {
      '/api/session': { user: { id: 1, name: 'Pessoa', role }, csrfToken: 'x' },
      '/api/status': { resolver: { connected: true, protectionEnabled: true }, sync: { complete: true } },
      '/api/clients': { items: [] },
      '/api/blocks': { items: [] },
      '/api/overview': { totals: { queries: 1, blocked: 0, domains: 10, clients: 2 }, series: [], topBlocked: [], topDomains: domains },
      '/api/domains': { items: domains.slice(0, 5), total: 5 },
      '/api/site-clients': { domain, items: devices, totals: { queries: 1113, blocked: 4, clients: 2 }, isBlocked: false },
    };
    await route.fulfill({ json: data[url.pathname] || { items: [] } });
  });
  return requests;
}
const noOverflow = page => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);

test('dashboard abre por padrão e o card leva ao site com o período mantido', async ({ page }) => {
  const requests = await mock(page);
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible();
  await expect(page.locator('.site-card')).toHaveCount(10);
  await expect(page.getByLabel('Dispositivo', { exact: true })).toHaveCount(0);
  expect(requests.overview.every(query => !query.has('client'))).toBe(true);
  expect(await noOverflow(page)).toBe(true);

  await page.getByLabel('Período', { exact: true }).selectOption('7d');
  await expect(page.locator('.site-card')).toHaveCount(10);
  await page.locator('.site-card').nth(2).click();

  await expect(page.getByRole('heading', { name: 'Por site', exact: true })).toBeVisible();
  await expect(page).toHaveURL(/#site\?domain=site3\.test&range=7d/);
  await expect(page.getByLabel('Site', { exact: true })).toHaveValue('site3.test');
  await expect(page.getByLabel('Período', { exact: true })).toHaveValue('7d');
  await expect(page.getByLabel('Dispositivo', { exact: true })).toHaveCount(0);
  await expect(page.getByRole('columnheader', { name: 'Bloqueadas', exact: true })).toBeVisible();
  await expect(page.locator('.site-table tbody tr')).toHaveCount(2);
  await expect(page.locator('.site-table tbody tr').nth(1)).toContainText('TV Sala');
  const last = requests.siteClients.at(-1);
  expect(last.get('domain')).toBe('site3.test');
  expect(last.get('range')).toBe('7d');
  expect(last.has('client')).toBe(false);
  await expect(page.getByRole('button', { name: 'Bloquear site', exact: true })).toHaveCount(0);
  expect(await noOverflow(page)).toBe(true);

  await page.reload();
  await expect(page.getByLabel('Site', { exact: true })).toHaveValue('site3.test');
  await expect(page.locator('.site-table tbody tr')).toHaveCount(2);
  await page.goBack();
  await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible();
});

test('por site sem seleção mostra estado vazio e o administrador pode bloquear', async ({ page }) => {
  await mock(page, { role: 'admin' });
  await page.goto('/#site');
  await expect(page.getByRole('heading', { name: 'Selecione um site', exact: true })).toBeVisible();
  const input = page.getByLabel('Site', { exact: true });
  await input.fill('Site1.test');
  await input.press('Enter');
  await expect(page).toHaveURL(/#site\?domain=site1\.test/);
  await expect(page.locator('.site-table tbody tr')).toHaveCount(2);
  await expect(page.getByRole('button', { name: 'Bloquear site', exact: true })).toBeVisible();
  expect(await noOverflow(page)).toBe(true);
});
