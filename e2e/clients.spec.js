import { test, expect } from '@playwright/test';

test('consulta individual exige seleção e troca os dados ao mudar dispositivo', async ({ page }) => {
  const requested = [];
  await page.route('**/api/**', async route => {
    const url = new URL(route.request().url());
    const client = url.searchParams.get('client');
    if (url.pathname === '/api/domains') requested.push(client);
    const data = {
      '/api/session': { user: { id: 1, name: 'Leitor', role: 'viewer' } },
      '/api/status': { adguard: { connected: true, protectionEnabled: true }, sync: { complete: true } },
      '/api/clients': { items: [{ id: '10.0.0.1', name: 'Ana' }, { id: '10.0.0.2', name: 'Bruno' }] },
      '/api/blocks': { items: [] },
      '/api/overview': { totals: { queries: 12, blocked: 1, domains: 1, clients: 1 }, series: [], topBlocked: [] },
      '/api/domains': { items: [{ domain: client === '10.0.0.1' ? 'ana.test' : 'bruno.test', queries: 12 }], total: 1 },
    };
    await route.fulfill({ json: data[url.pathname] || { items: [] } });
  });
  await page.goto('/#clients');
  await expect(page.getByRole('heading', { name: 'Por usuário', exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Selecione um dispositivo', exact: true })).toBeVisible();
  expect(requested).toEqual([]);
  const select = page.getByLabel('Usuário / dispositivo', { exact: true });
  await select.selectOption('10.0.0.1');
  await expect(page.locator('.domain-text')).toHaveText('ana.test');
  await select.selectOption('10.0.0.2');
  await expect(page.locator('.domain-text')).toHaveText('bruno.test');
  await page.getByLabel('Período', { exact: true }).selectOption('7d');
  await expect(page.locator('.domain-text')).toHaveText('bruno.test');
  expect(requested.every(Boolean)).toBe(true);
  await expect(page.getByRole('button', { name: 'Bloquear domínio', exact: true })).toHaveCount(0);
  await select.selectOption('');
  await expect(page.locator('.ranking-list')).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});
