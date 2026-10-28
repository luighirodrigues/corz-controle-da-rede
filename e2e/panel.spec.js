import { test, expect } from '@playwright/test';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';

test('ranking, bloqueios e usuários em uma interface direta', async ({ page, browser, baseURL }, testInfo) => {
  test.skip(process.env.E2E_LIVE !== '1', 'Integração real exige E2E_LIVE=1; cria e remove somente dados temporários.');
  const password = process.env.E2E_PASSWORD || (await readFile('.local-access.md', 'utf8')).match(/^Senha do painel: (.+)$/m)?.[1];
  const username = process.env.E2E_USERNAME || 'corz';
  const pageErrors = [];
  page.on('pageerror', (error) => pageErrors.push(error.message));
  async function login(target, loginName, loginPassword) {
    await target.goto('/');
    await target.getByLabel('Usuário', { exact: true }).fill(loginName);
    await target.getByLabel('Senha', { exact: true }).fill(loginPassword);
    await target.getByRole('button', { name: /^Entrar(?: no painel)?$/ }).click();
    await expect(target.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible();
  }
  async function navigate(name) {
    const open = page.getByRole('button', { name: 'Abrir menu', exact: true });
    if (await open.isVisible()) await open.click();
    await page.getByRole('navigation').getByRole('link', { name, exact: true }).click();
    await expect(page.getByRole('heading', { name, exact: true })).toBeVisible();
    if (await open.isVisible()) {
      await expect(open).toHaveAttribute('aria-expanded', 'false');
      await expect(page.getByRole('complementary', { name: 'Menu principal', exact: true })).not.toBeVisible();
    }
  }
  async function screenshot(name) {
    await mkdir('artifacts', { recursive: true });
    await page.screenshot({ path: `artifacts/${name}-${testInfo.project.name}.png`, fullPage: true, animations: 'disabled' });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  }
  let csrf, testUserId, ruleCreated = false;
  await login(page, username, password);
  const session = await (await page.request.get('/api/session')).json(); csrf = session.csrfToken;
  const headers = { Origin: baseURL, 'X-CSRF-Token': csrf };
  const original = await (await page.request.get('/api/blocks')).json();
  expect(original.stale).toBe(false);
  expect(original.items.some((item) => item.domain === 'example.com')).toBe(false);
  try {
    await expect(page.locator('nav a')).toHaveText(['Dashboard', 'Ranking', 'Por usuário', 'Por site', 'Bloqueados', 'Usuários']);
    await navigate('Ranking');
    await page.getByLabel('Período', { exact: true }).selectOption('30d');
    await expect(page.locator('.ranking-list tbody tr').first()).toBeVisible();
    await screenshot('ranking');
    const text = await page.locator('body').innerText();
    await writeFile(`artifacts/palavras-${testInfo.project.name}.json`, JSON.stringify({ words: text.split(/\s+/).filter(Boolean).length }));
    const openMenu = page.getByRole('button', { name: 'Abrir menu', exact: true });
    if (await openMenu.isVisible()) {
      await openMenu.click();
      await expect(openMenu).toHaveAttribute('aria-expanded', 'true');
      await page.keyboard.press('Escape');
      await expect(openMenu).toHaveAttribute('aria-expanded', 'false');
      await expect(openMenu).toBeFocused();
    }
    await page.getByLabel('Buscar domínio', { exact: true }).fill('sem-resultado-de-teste');
    await expect(page.getByRole('heading', { name: 'Nenhum domínio encontrado', exact: true })).toBeVisible();
    await page.getByLabel('Buscar domínio', { exact: true }).fill('');
    await expect(page.locator('.ranking-list tbody tr').first()).toBeVisible();
    await page.getByLabel('Dispositivo', { exact: true }).selectOption('127.0.0.1');
    await expect(page.locator('.ranking-list tbody tr').first()).toBeVisible();
    await page.getByLabel('Período', { exact: true }).selectOption('custom');
    const start = new Date(Date.now() - 29 * 86400000).toISOString().slice(0, 10);
    await page.getByLabel('De', { exact: true }).fill(start);
    await expect(page.locator('.ranking-list tbody tr').first()).toBeVisible();
    if (testInfo.project.name === 'desktop') {
      await page.route('**/api/domains?**', (route) => route.fulfill({ status: 502, contentType: 'application/json', body: JSON.stringify({ error: 'Falha de teste ao buscar dados.' }) }));
      await page.getByLabel('Período', { exact: true }).selectOption('7d');
      await expect(page.getByRole('alert').filter({ hasText: 'Falha de teste' })).toBeVisible();
      await expect(page.locator('.ranking-list tbody tr')).toHaveCount(0);
      await page.unroute('**/api/domains?**');
    }
    await page.getByLabel('Período', { exact: true }).selectOption('30d');
    await page.getByLabel('Dispositivo', { exact: true }).selectOption('');
    await expect(page.locator('.ranking-list tbody tr').first()).toBeVisible();
    await page.locator('.ranking-list tbody tr').first().getByRole('button', { name: 'Bloquear', exact: true }).click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await page.getByRole('button', { name: 'Cancelar', exact: true }).click();
    await page.getByText('Atividade', { exact: true }).click();
    await expect(page.getByRole('img', { name: 'Consultas DNS ao longo do período' })).toBeVisible();
    await page.getByText('Atividade', { exact: true }).click();
    await page.getByRole('button', { name: 'Bloquear domínio', exact: true }).click();
    await page.getByRole('dialog').getByLabel('Domínio', { exact: true }).fill('example.com');
    await page.getByRole('dialog').getByRole('button', { name: 'Continuar', exact: true }).click();
    await expect(page.getByRole('dialog')).toContainText('example.com');
    await page.getByRole('dialog').getByRole('button', { name: 'Bloquear', exact: true }).click();
    ruleCreated = true;
    await expect(page.getByRole('dialog')).not.toBeVisible();
    await navigate('Bloqueados');
    const blockedRow = page.locator('table tbody tr').filter({ hasText: 'example.com' }).first();
    await expect(blockedRow).toBeVisible();
    await screenshot('bloqueados');
    await blockedRow.getByRole('button', { name: 'Desbloquear', exact: true }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Desbloquear', exact: true }).click();
    await expect(page.getByRole('dialog')).not.toBeVisible();
    ruleCreated = false;
    await expect(page.getByRole('heading', { name: 'Nenhum domínio bloqueado', exact: true })).toBeVisible();
    await page.getByText('Histórico', { exact: true }).click();
    await expect(page.locator('.audit-panel table tbody tr').first()).toBeVisible();
    await page.getByText('Histórico', { exact: true }).click();
    await navigate('Usuários');
    const suffix = randomBytes(4).toString('hex');
    const qaName = `Teste ${suffix}`, qaUser = `qa_${suffix}`, qaPassword = randomBytes(18).toString('base64url');
    await page.getByRole('button', { name: 'Criar usuário', exact: true }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Nome', { exact: true }).fill(qaName);
    await dialog.getByLabel('Usuário', { exact: true }).fill(qaUser);
    await dialog.getByLabel('Senha', { exact: true }).fill(qaPassword);
    await dialog.getByRole('combobox', { name: 'Perfil', exact: true }).selectOption('viewer');
    const creation = page.waitForResponse((response) => response.url().endsWith('/api/users') && response.request().method() === 'POST');
    await dialog.getByRole('button', { name: 'Criar usuário', exact: true }).click();
    const response = await creation;
    expect(response.status()).toBe(201);
    testUserId = (await response.json()).user.id;
    await expect(dialog).not.toBeVisible();
    const userRow = page.locator('tr').filter({ hasText: `@${qaUser}` });
    await expect(userRow).toBeVisible();
    await userRow.getByRole('button', { name: `Editar ${qaName}`, exact: true }).click();
    await page.getByRole('dialog').getByLabel('Nome', { exact: true }).fill(`Editado ${suffix}`);
    await page.getByRole('dialog').getByRole('button', { name: 'Salvar', exact: true }).click();
    await expect(page.getByRole('dialog')).not.toBeVisible();
    await expect(userRow).toContainText(`Editado ${suffix}`);
    const readerContext = await browser.newContext({ baseURL, viewport: testInfo.project.use.viewport });
    try {
      const reader = await readerContext.newPage();
      await login(reader, qaUser, qaPassword);
      await expect(reader.locator('nav a')).toHaveText(['Dashboard', 'Ranking', 'Por usuário', 'Por site', 'Bloqueados']);
      await reader.goto('/#overview');
      await expect(reader.getByRole('button', { name: 'Bloquear domínio', exact: true })).toHaveCount(0);
      await expect(reader.locator('.ranking-list tbody button')).toHaveCount(0);
    } finally { await readerContext.close(); }
    await userRow.getByRole('button', { name: `Remover Editado ${suffix}`, exact: true }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Remover', exact: true }).click();
    await expect(userRow).toHaveCount(0);
    testUserId = null;
    if (testInfo.project.name === 'mobile') {
      expect(await page.locator('.users-table').evaluate((table) => table.parentElement.scrollWidth <= table.parentElement.clientWidth)).toBe(true);
      await expect(page.locator('.users-table .user-cell').first()).toBeInViewport({ ratio: 1 });
    }
    await screenshot('usuarios');
    await navigate('Ranking');
    await page.keyboard.press('Tab');
    expect(await page.evaluate(() => !!document.activeElement && document.activeElement !== document.body)).toBe(true);
    expect(pageErrors).toEqual([]);
  } finally {
    testInfo.setTimeout(testInfo.timeout + 15000);
    if (ruleCreated) await page.request.delete('/api/blocks', { headers, data: { domain: 'example.com', rule: '||example.com^' } });
    if (testUserId) await page.request.delete(`/api/users/${testUserId}`, { headers });
    const final = await (await page.request.get('/api/blocks')).json();
    expect(final.items.map((item) => item.rule)).toEqual(original.items.map((item) => item.rule));
  }
});
