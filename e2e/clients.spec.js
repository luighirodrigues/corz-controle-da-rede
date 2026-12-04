import { test, expect } from '@playwright/test';

// Last resolvedor DNS collection: Ana queried 5 min before (active), Bruno 2 h 10 before, the TV two days before.
const SYNCED = '2026-11-05T21:00:00.000Z';
const clients = [
  { id: '10.0.0.20', name: 'Ana', queries: 812, lastSeen: '2026-11-05T20:55:00.000Z' },
  { id: '10.0.0.31', name: 'Bruno', queries: 300, lastSeen: '2026-11-05T18:50:00.000Z' },
  { id: '10.0.0.45', name: 'TV da sala', queries: 40, lastSeen: '2026-11-03T15:00:00.000Z' },
  { id: '10.0.0.99', name: '10.0.0.99', queries: 0, lastSeen: null },
];
const days = [
  { date: '2026-11-03', first: '09:00', last: '10:30', activeMinutes: 75, queries: 120 },
  { date: '2026-11-04', first: null, last: null, activeMinutes: 0, queries: 0 },
  { date: '2026-11-05', first: '08:12', last: '18:40', activeMinutes: 380, queries: 900 },
];
const dayData = (date) => ({
  date, summary: { first: '08:12', last: '18:40', activeMinutes: 380, queries: 900, blocked: 2 },
  general: [{ start: '08:12', end: '09:40', queries: 300, top: ['youtube.com', 'googlevideo.com', 'instagram.com'] }, { start: '14:05', end: '14:50', queries: 120, top: ['whatsapp.net'] }],
  sites: [{ domain: 'youtube.com', activeMinutes: 90, queries: 200, sessions: [{ start: '08:12', end: '09:40', queries: 200 }] }],
  others: { domains: 3, activeMinutes: 40 },
});
const heatmap = Array.from({ length: 24 }, (_, hour) => ({ weekday: 4, hour, queries: hour + 1 }));

async function mock(page, { role = 'viewer' } = {}) {
  const seen = { day: [], insights: [], domains: [], activity: [], alias: [] };
  let items = clients;
  await page.route('**/api/**', async route => {
    const url = new URL(route.request().url());
    const q = url.searchParams;
    if (url.pathname === '/api/client-day') seen.day.push(q.get('date'));
    if (url.pathname === '/api/insights') seen.insights.push(q);
    if (url.pathname === '/api/domains') seen.domains.push(q);
    if (url.pathname === '/api/client-activity') seen.activity.push(q);
    const client = q.get('client');
    if (url.pathname === '/api/client-alias' && route.request().method() === 'PUT') {
      const body = route.request().postDataJSON();
      seen.alias.push(body);
      items = clients.map((item) => item.id === body.client ? { ...item, name: body.name || item.name, alias: body.name || null, originalName: item.name } : item);
      return route.fulfill({ json: { client: body.client, alias: body.name || null } });
    }
    const data = {
      '/api/session': { user: { id: 1, name: role === 'admin' ? 'Admin' : 'Leitor', role }, csrfToken: 'x' },
      '/api/status': { resolver: { connected: true, protectionEnabled: true }, sync: { complete: true, lastSuccess: SYNCED } },
      '/api/clients': { items },
      '/api/blocks': { items: [] },
      '/api/overview': { totals: { queries: 12, blocked: 1, domains: 1, clients: 1 }, series: [], topBlocked: [], topDomains: [] },
      '/api/domains': { items: [{ domain: client === '10.0.0.20' ? 'ana.test' : 'bruno.test', queries: 12 }], total: 1 },
      '/api/client-activity': { period: {}, window: q.get('hourFrom') ? { from: q.get('hourFrom'), to: q.get('hourTo') } : null, summary: { queries: 1020, blocked: 2, activeMinutes: 455, activeDays: 2, totalDays: 3, firstSeen: null, lastSeen: null }, days, sites: [{ domain: 'youtube.com', activeMinutes: 250, queries: 600, blocked: 0 }] },
      '/api/client-day': dayData(q.get('date')),
      '/api/insights': { period: {}, window: q.get('hourFrom') ? { from: q.get('hourFrom'), to: q.get('hourTo') } : null, sites: { items: [{ domain: 'youtube.com', queries: 600 }], others: 0, total: 600, hidden: { queries: 0, domains: 0, applied: true } }, apps: { items: [], others: 0, identified: 0, identifiedPct: 0 }, devices: [], heatmap },
    };
    await route.fulfill({ json: data[url.pathname] || { items: [] } });
  });
  return seen;
}
const noOverflow = page => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);

test('sem usuário aparecem os ativos recentemente e o clique escolhe', async ({ page }) => {
  const seen = await mock(page);
  await page.goto('/#clients');
  await expect(page.getByRole('heading', { name: 'Por usuário', exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Ativos recentemente' })).toBeVisible();
  const cards = page.locator('.recent-users .site-card');
  await expect(cards).toHaveCount(3); // the device without queries is not listed
  await expect(cards.nth(0)).toContainText('Ativo agora');
  await expect(cards.nth(1)).toContainText('Visto há 2 h');
  await expect(cards.nth(2)).toContainText('Visto 03/11');
  expect(seen.activity).toEqual([]);
  await cards.nth(1).click();
  await expect(page.locator('.device-trigger')).toContainText('Bruno');
  expect(page.url()).toContain('client=10.0.0.31');
  await expect(page.locator('.domain-text')).toHaveText('bruno.test');
});

test('seletor: busca ignora acentos, ordena por atividade e funciona pelo teclado', async ({ page }) => {
  await mock(page);
  await page.goto('/#clients');
  const trigger = page.locator('.device-trigger');
  await trigger.click();
  const box = page.getByRole('combobox', { name: 'Usuário' });
  await expect(box).toBeFocused();
  await expect(page.getByRole('option')).toHaveText([/Ana.*Ativo agora/, /Bruno/, /TV da sala/, /10\.0\.0\.99.*Sem consultas registradas/]);
  await box.fill('ÂNA');
  await expect(page.getByRole('option')).toHaveCount(1);
  await box.fill('10.0.0.45');
  await expect(page.getByRole('option')).toHaveText([/TV da sala/]);
  await box.fill('zzz');
  await expect(page.getByText('Nenhum usuário encontrado.')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(box).toHaveCount(0);
  await expect(trigger).toBeFocused();

  await page.keyboard.press('ArrowDown'); // opens
  await expect(box).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('Enter'); // second option: Bruno
  await expect(box).toHaveCount(0);
  await expect(trigger).toBeFocused();
  await expect(trigger).toContainText('Bruno');
  await expect(trigger).toContainText('10.0.0.31');
  await page.getByRole('button', { name: 'Limpar usuário' }).click();
  await expect(page.getByRole('heading', { name: 'Ativos recentemente' })).toBeVisible();
});

test('com usuário aparecem roscas, mapa de calor, dias e linha do tempo; trocar o dia muda a URL', async ({ page }) => {
  const seen = await mock(page);
  await page.goto('/#clients?client=10.0.0.20');
  await expect(page.locator('.device-trigger')).toContainText('Ana');
  await expect(page.getByRole('heading', { name: 'Sites', exact: true })).toBeVisible();
  await expect(page.getByRole('table', { name: 'Consultas por dia da semana e hora' })).toBeVisible();
  await expect(page.getByText('7h35')).toBeVisible(); // 455 min
  await expect(page.getByText('2 de 3')).toBeVisible();
  const strip = page.getByRole('group', { name: 'Dias do período' });
  await expect(strip.getByRole('button')).toHaveCount(3);
  await expect(strip.getByRole('button', { name: /05\/11: das 08:12 às 18:40, 6 horas e 20 minutos ativo/ })).toHaveAttribute('aria-pressed', 'true');
  await expect(strip.getByRole('button', { name: /04\/11: sem uso/ })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Linha do tempo de qui, 05/11' })).toBeVisible();
  expect([...new Set(seen.day)]).toEqual(['2026-11-05']); // the shell reloads every page once after the first sync status

  // Keyboard focus shows the time and the busiest sites of a block.
  await page.getByRole('img', { name: /08:12–09:40 · 300 consultas · youtube.com, googlevideo.com, instagram.com/ }).focus();
  await expect(page.locator('.timeline-tip')).toContainText('08:12–09:40');

  await strip.getByRole('button', { name: /03\/11/ }).click();
  await expect(page.getByRole('heading', { name: 'Linha do tempo de ter, 03/11' })).toBeVisible();
  expect(page.url()).toContain('day=2026-11-03');
  expect(seen.day.at(-1)).toBe('2026-11-03');
  expect(await noOverflow(page)).toBe(true);
});

test('o clique no mapa de calor preenche Das/Até e vale para os gráficos', async ({ page }) => {
  const seen = await mock(page);
  await page.goto('/#clients?client=10.0.0.20');
  await page.getByRole('button', { name: /quinta-feira, 09 horas/ }).click();
  await expect(page.getByLabel('Das', { exact: true })).toHaveValue('09:00');
  await expect(page.getByLabel('Até', { exact: true })).toHaveValue('10:00');
  expect(page.url()).toContain('hourFrom=09%3A00');
  await expect.poll(() => seen.insights.some(q => q.get('hourFrom') === '09:00' && q.get('hourTo') === '10:00' && q.get('client') === '10.0.0.20')).toBe(true);
  await expect.poll(() => seen.activity.some(q => q.get('hourFrom') === '09:00')).toBe(true);
  await expect.poll(() => seen.domains.some(q => q.get('hourFrom') === '09:00')).toBe(true);
});

test('o link do dashboard abre o usuário certo e a lista aberta não cria rolagem horizontal', async ({ page }) => {
  await mock(page);
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto('/#clients?client=10.0.0.31&range=7d');
  await expect(page.locator('.device-trigger')).toContainText('Bruno');
  await expect(page.getByLabel('Período', { exact: true })).toHaveValue('7d');
  await page.locator('.device-trigger').click();
  await expect(page.getByRole('option', { name: /Ana/ })).toBeVisible();
  expect(await noOverflow(page)).toBe(true);
  const popup = await page.locator('.device-popup').boundingBox();
  expect(popup.x).toBeGreaterThanOrEqual(0);
  expect(popup.x + popup.width).toBeLessThanOrEqual(375);
});

test('leitor não vê o lápis para dar nome', async ({ page }) => {
  await mock(page);
  await page.goto('/#clients?client=10.0.0.20');
  await expect(page.locator('.device-trigger')).toContainText('Ana');
  await expect(page.getByRole('button', { name: 'Limpar usuário' })).toBeVisible();
  await expect(page.getByRole('button', { name: /Dar nome a/ })).toHaveCount(0);
});

test('administrador dá nome a um IP pelo lápis e o seletor mostra o apelido', async ({ page }) => {
  const seen = await mock(page, { role: 'admin' });
  await page.goto('/#clients?client=10.0.0.99');
  const trigger = page.locator('.device-trigger');
  await expect(trigger).toContainText('10.0.0.99');
  await page.getByRole('button', { name: 'Dar nome a 10.0.0.99' }).click();
  const dialog = page.getByRole('dialog', { name: 'Dar nome ao dispositivo' });
  await expect(dialog).toContainText('10.0.0.99');
  await expect(dialog).toContainText('Fica só no painel e vale para todos os usuários.');
  await expect(dialog.getByRole('button', { name: 'Remover nome' })).toHaveCount(0);
  const field = dialog.getByLabel('Nome', { exact: true });
  await expect(field).toBeFocused();
  expect(await noOverflow(page)).toBe(true);
  await field.fill('  Notebook da Ana ');
  await dialog.getByRole('button', { name: 'Salvar' }).click();
  await expect(page.getByText('Nome salvo.')).toBeVisible();
  await expect(dialog).toHaveCount(0);
  expect(seen.alias).toEqual([{ client: '10.0.0.99', name: 'Notebook da Ana' }]);
  await expect(trigger).toContainText('Notebook da Ana');
  await expect(trigger).toContainText('10.0.0.99');

  // Reopening shows the current alias; removing sends an empty name.
  await page.getByRole('button', { name: 'Dar nome a Notebook da Ana' }).click();
  await expect(page.getByRole('dialog').getByLabel('Nome', { exact: true })).toHaveValue('Notebook da Ana');
  await page.getByRole('dialog').getByRole('button', { name: 'Remover nome' }).click();
  await expect(page.getByText('Nome removido.')).toBeVisible();
  expect(seen.alias.at(-1)).toEqual({ client: '10.0.0.99', name: '' });
});
