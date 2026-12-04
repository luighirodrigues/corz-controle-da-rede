import { test, expect } from '@playwright/test';

test('tema persiste e bloqueios exigem confirmação antes de enviar', async ({ page }) => {
  const writes = [];
  await page.route('**/api/**', async route => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/auth/activity') return route.fulfill({ json: { ok: true } });
    if (route.request().method() !== 'GET') { writes.push(path); return route.fulfill({ json: { confirmed: true } }); }
    const payloads = {
      '/api/session': { user: { id: 1, name: 'Teste', role: 'admin' }, csrfToken: 'test' },
      '/api/status': { resolver: { connected: true, protectionEnabled: true }, sync: { complete: true } },
      '/api/clients': { items: [] },
      '/api/blocks': { items: [{ domain: 'bloqueado.test', rule: '||bloqueado.test^' }] },
      '/api/domains': { items: [{ domain: 'livre.test', queries: 10 }], total: 1 },
      '/api/overview': { totals: { queries: 10, blocked: 0, domains: 1, clients: 1 }, series: [], topBlocked: [] },
      '/api/audit': { items: [] },
    };
    await route.fulfill({ json: payloads[path] || { items: [] } });
  });
  await page.goto('/#overview');
  await page.getByRole('button', { name: 'Ativar tema escuro' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await page.getByRole('button', { name: 'Bloquear', exact: true }).click();
  await expect(page.getByRole('dialog')).toContainText('livre.test');
  expect(writes).toEqual([]);
  await page.getByRole('button', { name: 'Cancelar', exact: true }).click();
  await page.getByRole('button', { name: 'Bloquear domínio', exact: true }).click();
  await page.getByRole('dialog').getByLabel('Domínio', { exact: true }).fill('manual.test');
  await page.getByRole('button', { name: 'Continuar', exact: true }).click();
  await expect(page.getByRole('dialog')).toContainText('manual.test');
  expect(writes).toEqual([]);
  await page.getByRole('dialog').getByRole('button', { name: 'Bloquear', exact: true }).click();
  await expect(page.getByRole('dialog')).not.toBeVisible();
  expect(writes).toEqual(['/api/blocks']);
  await page.goto('/#blocks');
  await page.getByRole('button', { name: 'Desbloquear', exact: true }).click();
  await expect(page.getByRole('dialog')).toContainText('Remover este bloqueio?');
  expect(writes).toHaveLength(1);
  await page.getByRole('button', { name: 'Cancelar', exact: true }).click();
  await page.getByRole('button', { name: 'Ativar tema claro' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
});
