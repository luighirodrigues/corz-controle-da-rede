import { test, expect } from '@playwright/test';

const noOverflow = (page) =>
  page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);

function createMockServer(initialState = {}) {
  const state = {
    user: initialState.user ?? {
      id: 1,
      name: 'Admin Global',
      username: 'admin',
      role: 'admin',
      mfaEnabled: false,
    },
    reauthRequired: initialState.reauthRequired ?? false,
    companies: structuredClone(
      initialState.companies ?? [
        { id: 1, name: 'Empresa Alfa', active: true, role: 'admin' },
        { id: 2, name: 'Empresa Beta', active: true, role: 'admin' },
      ],
    ),
    membersByCompany: structuredClone(
      initialState.membersByCompany ?? {
        1: [{ userId: 2, role: 'operator' }],
        2: [{ userId: 2, role: 'viewer' }],
      },
    ),
    users: structuredClone(
      initialState.users ?? [
        {
          id: 1,
          name: 'Admin Global',
          username: 'admin',
          role: 'admin',
          status: 'active',
          createdAt: '2026-12-01T10:00:00.000Z',
        },
        {
          id: 2,
          name: 'Operador Silva',
          username: 'silva',
          role: 'company_member',
          status: 'active',
          createdAt: '2026-12-01T11:00:00.000Z',
        },
      ],
    ),
    routersByCompany: structuredClone(
      initialState.routersByCompany ?? {
        1: [
          {
            id: 10,
            companyId: 1,
            name: 'AR280 Matriz',
            brand: 'huawei',
            model: 'AR280',
            managementHost: '10.10.0.1',
            managementPort: 22,
            transport: 'ssh',
            username: 'corz-ops',
            firmware: 'V600R025C10SPC200B833',
            active: true,
            configVersion: 1,
            hasCredential: true,
            lanNetworks: ['192.168.10.0/24'],
            wanTargets: ['GE0/0/1'],
            connectionStatus: 'valid',
            connectionTestedAt: '2026-12-04T15:00:00.000Z',
            connectionTestedVersion: 1,
            availableActions: ['conntrack_clear', 'port_forward', 'dmz'],
          },
          {
            id: 11,
            companyId: 1,
            name: 'MikroTik Novo',
            brand: 'mikrotik',
            model: 'RB750Gr3',
            managementHost: '10.10.0.2',
            managementPort: 443,
            transport: 'https',
            username: 'api-user',
            firmware: null,
            active: true,
            configVersion: 1,
            hasCredential: false,
            lanNetworks: [],
            wanTargets: [],
            connectionStatus: 'untested',
            connectionTestedAt: null,
            connectionTestedVersion: null,
            availableActions: [],
          },
        ],
        2: [
          {
            id: 20,
            companyId: 2,
            name: 'AR280 Filial',
            brand: 'huawei',
            model: 'AR280',
            managementHost: '10.20.0.1',
            managementPort: 22,
            transport: 'ssh',
            username: 'corz-ops',
            firmware: 'V600R025C10SPC200B833',
            active: true,
            configVersion: 1,
            hasCredential: true,
            lanNetworks: ['192.168.20.0/24'],
            wanTargets: ['GE0/0/1', 'GE0/0/2'],
            connectionStatus: 'valid',
            connectionTestedAt: '2026-12-04T14:00:00.000Z',
            connectionTestedVersion: 1,
            availableActions: ['conntrack_clear'],
          },
        ],
      },
    ),
    operationsByRouter: structuredClone(
      initialState.operationsByRouter ?? {
        10: [],
        11: [],
        20: [
          {
            id: 201,
            companyId: 2,
            routerId: 20,
            userId: 2,
            configVersion: 1,
            type: 'conntrack_clear',
            parameters: {},
            status: 'confirmed',
            createdAt: '2026-12-04T14:10:00.000Z',
            finishedAt: '2026-12-04T14:10:02.000Z',
            result: { summary: 'Tabela conntrack limpa' },
            resolution: null,
          },
        ],
      },
    ),
    nextCompanyId: 3,
    nextRouterId: 30,
    nextUserId: 10,
    nextOperationId: 500,
    requests: [],
    dnsRequests: [],
    operationPayloads: [],
    failNextOperation: initialState.failNextOperation ?? null,
    delayByPath: initialState.delayByPath ?? {},
  };

  async function install(page) {
    await page.route('**/api/**', async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      const path = url.pathname;
      const method = req.method();
      const body = method === 'GET' ? null : req.postDataJSON();
      state.requests.push({ method, path, search: url.search, body });

      if (
        [
          '/api/status',
          '/api/clients',
          '/api/blocks',
          '/api/overview',
          '/api/domains',
          '/api/insights',
          '/api/latency',
          '/api/client-activity',
          '/api/client-day',
          '/api/audit',
          '/api/hidden-domains',
          '/api/site-clients',
        ].includes(path)
      ) {
        state.dnsRequests.push(path);
      }

      const delay = state.delayByPath[path];
      if (delay) {
        await new Promise((r) => setTimeout(r, delay));
      }

      if (path === '/api/auth/activity') {
        return route.fulfill({ json: { ok: true } });
      }
      if (path === '/api/session') {
        return route.fulfill({
          json: { user: state.user, csrfToken: 'csrf-test', setupRequired: false },
        });
      }
      if (path === '/api/auth/reauth' && method === 'POST') {
        if (!body?.password || body.password === 'errada') {
          return route.fulfill({
            status: 401,
            json: {
              error: 'Credenciais ou solicitação inválidas.',
              code: 'AUTH_CREDENTIALS_INVALID',
            },
          });
        }
        state.reauthRequired = false;
        return route.fulfill({ json: { ok: true } });
      }

      const requireRecentAuth = () => {
        if (state.reauthRequired) {
          return route.fulfill({
            status: 403,
            json: { error: 'Reautentique para continuar.' },
          });
        }
        return null;
      };

      if (path === '/api/companies' && method === 'GET') {
        return route.fulfill({ json: { items: state.companies } });
      }
      if (path === '/api/companies' && method === 'POST') {
        const blocked = requireRecentAuth();
        if (blocked) return blocked;
        const created = {
          id: state.nextCompanyId++,
          name: body.name,
          active: body.active ?? true,
          role: 'admin',
        };
        state.companies.push(created);
        state.routersByCompany[created.id] = [];
        state.membersByCompany[created.id] = [];
        return route.fulfill({ status: 201, json: created });
      }
      const companyMatch = path.match(/^\/api\/companies\/(\d+)$/);
      if (companyMatch && method === 'PATCH') {
        const blocked = requireRecentAuth();
        if (blocked) return blocked;
        const id = Number(companyMatch[1]);
        const target = state.companies.find((c) => c.id === id);
        if (!target) return route.fulfill({ status: 404, json: { error: 'Não encontrada.' } });
        Object.assign(target, {
          ...(body.name !== undefined ? { name: body.name } : {}),
          ...(body.active !== undefined ? { active: body.active } : {}),
        });
        return route.fulfill({ json: target });
      }

      const membersMatch = path.match(/^\/api\/companies\/(\d+)\/members$/);
      if (membersMatch && method === 'GET') {
        const cid = Number(membersMatch[1]);
        return route.fulfill({ json: { items: state.membersByCompany[cid] ?? [] } });
      }
      const memberMatch = path.match(/^\/api\/companies\/(\d+)\/members\/(\d+)$/);
      if (memberMatch && method === 'PUT') {
        const blocked = requireRecentAuth();
        if (blocked) return blocked;
        const cid = Number(memberMatch[1]);
        const uid = Number(memberMatch[2]);
        const list = (state.membersByCompany[cid] ??= []);
        const existing = list.find((m) => m.userId === uid);
        if (existing) existing.role = body.role;
        else list.push({ userId: uid, role: body.role });
        return route.fulfill({ json: { userId: uid, role: body.role } });
      }
      if (memberMatch && method === 'DELETE') {
        const blocked = requireRecentAuth();
        if (blocked) return blocked;
        const cid = Number(memberMatch[1]);
        const uid = Number(memberMatch[2]);
        state.membersByCompany[cid] = (state.membersByCompany[cid] ?? []).filter(
          (m) => m.userId !== uid,
        );
        return route.fulfill({ json: { ok: true } });
      }

      if (path === '/api/users' && method === 'GET') {
        return route.fulfill({ json: { items: state.users } });
      }
      if (path === '/api/users' && method === 'POST') {
        const blocked = requireRecentAuth();
        if (blocked) return blocked;
        const created = {
          id: state.nextUserId++,
          name: body.name,
          username: body.username,
          role: body.role,
          status: 'pending',
          createdAt: '2026-12-04T19:00:00.000Z',
        };
        state.users.push(created);
        if (body.role === 'company_member' && body.companyId) {
          const list = (state.membersByCompany[body.companyId] ??= []);
          list.push({ userId: created.id, role: body.companyRole });
        }
        return route.fulfill({
          status: 201,
          json: { user: created, token: 'invite-token-12345678901234567890' },
        });
      }

      const routersMatch = path.match(/^\/api\/companies\/(\d+)\/routers$/);
      if (routersMatch && method === 'GET') {
        const cid = Number(routersMatch[1]);
        return route.fulfill({ json: { items: state.routersByCompany[cid] ?? [] } });
      }
      if (routersMatch && method === 'POST') {
        const blocked = requireRecentAuth();
        if (blocked) return blocked;
        const cid = Number(routersMatch[1]);
        const created = {
          id: state.nextRouterId++,
          companyId: cid,
          name: body.name,
          brand: body.brand,
          model: body.model,
          managementHost: body.managementHost,
          managementPort: body.managementPort,
          transport: body.transport,
          username: body.username,
          firmware: null,
          active: body.active ?? true,
          configVersion: 1,
          hasCredential: Boolean(body.password),
          lanNetworks: body.lanNetworks ?? [],
          wanTargets: body.wanTargets ?? [],
          connectionStatus: 'untested',
          connectionTestedAt: null,
          connectionTestedVersion: null,
          availableActions: [],
        };
        (state.routersByCompany[cid] ??= []).push(created);
        state.operationsByRouter[created.id] = [];
        return route.fulfill({ status: 201, json: created });
      }

      const routerMatch = path.match(/^\/api\/companies\/(\d+)\/routers\/(\d+)$/);
      if (routerMatch && method === 'PATCH') {
        const blocked = requireRecentAuth();
        if (blocked) return blocked;
        const cid = Number(routerMatch[1]);
        const rid = Number(routerMatch[2]);
        const router = (state.routersByCompany[cid] ?? []).find((r) => r.id === rid);
        if (!router) return route.fulfill({ status: 404, json: { error: 'Não encontrado.' } });
        Object.assign(router, {
          ...(body.name !== undefined ? { name: body.name } : {}),
          ...(body.brand !== undefined ? { brand: body.brand } : {}),
          ...(body.model !== undefined ? { model: body.model } : {}),
          ...(body.managementHost !== undefined ? { managementHost: body.managementHost } : {}),
          ...(body.managementPort !== undefined ? { managementPort: body.managementPort } : {}),
          ...(body.transport !== undefined ? { transport: body.transport } : {}),
          ...(body.username !== undefined ? { username: body.username } : {}),
          ...(body.active !== undefined ? { active: body.active } : {}),
          ...(body.lanNetworks !== undefined ? { lanNetworks: body.lanNetworks } : {}),
          ...(body.wanTargets !== undefined ? { wanTargets: body.wanTargets } : {}),
          ...(body.password ? { hasCredential: true } : {}),
          configVersion: router.configVersion + 1,
          connectionStatus: 'untested',
        });
        return route.fulfill({ json: router });
      }

      const connTestMatch = path.match(
        /^\/api\/companies\/(\d+)\/routers\/(\d+)\/connection-test$/,
      );
      if (connTestMatch && method === 'POST') {
        const blocked = requireRecentAuth();
        if (blocked) return blocked;
        const cid = Number(connTestMatch[1]);
        const rid = Number(connTestMatch[2]);
        const router = (state.routersByCompany[cid] ?? []).find((r) => r.id === rid);
        if (!router) return route.fulfill({ status: 404, json: { error: 'Não encontrado.' } });
        router.connectionStatus = 'valid';
        router.connectionTestedAt = '2026-12-04T20:10:00.000Z';
        router.connectionTestedVersion = router.configVersion;
        router.firmware = router.brand === 'huawei' ? 'V600R025C10SPC200B833' : '7.16.1';
        return route.fulfill({ json: router });
      }

      const opsMatch = path.match(/^\/api\/companies\/(\d+)\/routers\/(\d+)\/operations$/);
      if (opsMatch && method === 'GET') {
        const rid = Number(opsMatch[2]);
        const all = state.operationsByRouter[rid] ?? [];
        const limit = Number(url.searchParams.get('limit') || 10);
        const offset = Number(url.searchParams.get('offset') || 0);
        return route.fulfill({
          json: {
            items: all.slice(offset, offset + limit),
            total: all.length,
            limit,
            offset,
          },
        });
      }
      if (opsMatch && method === 'POST') {
        const cid = Number(opsMatch[1]);
        const rid = Number(opsMatch[2]);
        state.operationPayloads.push(body);
        if (state.failNextOperation === 'network') {
          state.failNextOperation = null;
          return route.abort('failed');
        }
        const blocked = requireRecentAuth();
        if (blocked) return blocked;

        const list = (state.operationsByRouter[rid] ??= []);
        const existing = list.find((op) => op.idempotencyKey === body.idempotencyKey);
        if (existing) return route.fulfill({ json: existing });

        const created = {
          id: state.nextOperationId++,
          companyId: cid,
          routerId: rid,
          userId: state.user.id,
          configVersion: 1,
          type: body.type,
          parameters: body.parameters,
          idempotencyKey: body.idempotencyKey,
          status: 'confirmed',
          createdAt: '2026-12-04T20:12:00.000Z',
          finishedAt: '2026-12-04T20:12:03.000Z',
          result: { summary: 'Regra aplicada e verificada' },
          resolution: null,
        };
        list.unshift(created);
        return route.fulfill({ status: 201, json: created });
      }

      const resolveMatch = path.match(
        /^\/api\/companies\/(\d+)\/routers\/(\d+)\/operations\/(\d+)\/resolve$/,
      );
      if (resolveMatch && method === 'POST') {
        const blocked = requireRecentAuth();
        if (blocked) return blocked;
        const rid = Number(resolveMatch[2]);
        const oid = Number(resolveMatch[3]);
        const op = (state.operationsByRouter[rid] ?? []).find((item) => item.id === oid);
        if (!op) return route.fulfill({ status: 404, json: { error: 'Não encontrada.' } });
        op.resolution = {
          userId: state.user.id,
          resolvedAt: '2026-12-04T20:15:00.000Z',
          reason: body.reason,
        };
        return route.fulfill({ json: op });
      }

      const fallback = {
        '/api/status': {
          resolver: { connected: true, protectionEnabled: true },
          sync: { complete: true },
        },
        '/api/clients': { items: [] },
        '/api/blocks': { items: [] },
        '/api/overview': { totals: { queries: 0, blocked: 0, domains: 0, clients: 0 }, series: [], topBlocked: [], topDomains: [] },
        '/api/domains': { items: [], total: 0 },
        '/api/insights': { sites: { items: [], others: 0, total: 0, hidden: { queries: 0, domains: 0, applied: true } }, apps: { items: [], others: 0, identified: 0, identifiedPct: 0 }, devices: [], heatmap: [] },
      };
      return route.fulfill({ json: fallback[path] ?? { items: [] } });
    });
  }

  return { state, install };
}

test('admin cria empresa com reautenticação, cadastra roteador sem expor segredo e convida/vincula membro', async ({ page }) => {
  const mock = createMockServer({ reauthRequired: true });
  await mock.install(page);

  await page.goto('/#companies');
  await expect(page.locator('nav a')).toContainText(['Empresas', 'Equipamentos', 'Usuários']);
  await expect(page.getByRole('heading', { name: 'Empresas', exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Nova empresa', exact: true }).click();
  await page.getByRole('dialog').getByLabel('Nome', { exact: true }).fill('Empresa Gama');
  await page.getByRole('dialog').getByRole('button', { name: 'Salvar', exact: true }).click();

  await expect(page.getByRole('heading', { name: 'Reautenticação necessária' })).toBeVisible();
  await page.getByRole('dialog').getByLabel('Senha atual', { exact: true }).fill('senha-valida-123');
  await page.getByRole('dialog').getByRole('button', { name: 'Confirmar identidade', exact: true }).click();

  await expect(page.getByRole('cell', { name: 'Empresa Gama', exact: true })).toBeVisible();
  const gamaRow = page.locator('tr').filter({ hasText: 'Empresa Gama' });
  await gamaRow.getByRole('button', { name: 'Desativar', exact: true }).click();
  await expect(gamaRow.getByText('Inativa', { exact: true })).toBeVisible();
  await gamaRow.getByRole('button', { name: 'Ativar', exact: true }).click();
  await expect(gamaRow.getByText('Ativa', { exact: true })).toBeVisible();
  expect(await noOverflow(page)).toBe(true);

  await page.goto('/#routers');
  await expect(page.getByRole('heading', { name: 'Equipamentos', exact: true })).toBeVisible();
  await page.getByLabel('Empresa', { exact: true }).selectOption('1');
  await page.getByRole('button', { name: 'Novo equipamento', exact: true }).click();
  const routerDialog = page.getByRole('dialog');
  await routerDialog.getByLabel('Nome', { exact: true }).fill('AR280 Filial Sul');
  await routerDialog.getByLabel('Marca', { exact: true }).selectOption('huawei');
  await routerDialog.getByLabel('Modelo', { exact: true }).fill('AR280');
  await routerDialog.getByLabel('Host de gerenciamento', { exact: true }).fill('10.10.5.1');
  await routerDialog.getByLabel('Porta', { exact: true }).fill('22');
  await routerDialog.getByLabel('Transporte', { exact: true }).selectOption('ssh');
  await routerDialog.getByLabel('Usuário', { exact: true }).fill('ops');
  await routerDialog.getByLabel('Senha (somente gravação)', { exact: true }).fill('segredo-super-forte');
  await routerDialog.getByLabel('Impressão digital SSH (SHA256)', { exact: true }).fill('SHA256:abc123fingerprint');
  await routerDialog.getByLabel('Redes LAN (CIDR)', { exact: true }).fill('192.168.50.0/24');
  await routerDialog.getByLabel('Alvos WAN autorizados', { exact: true }).fill('GE0/0/1');
  await routerDialog.getByRole('button', { name: 'Salvar equipamento', exact: true }).click();

  const createdCard = page.locator('.router-card', { hasText: 'AR280 Filial Sul' });
  await expect(createdCard).toBeVisible();
  expect(await page.locator('body').innerText()).not.toContain('segredo-super-forte');
  expect(await page.locator('body').innerText()).not.toContain('SHA256:abc123fingerprint');

  await page.getByRole('button', { name: 'Editar AR280 Filial Sul', exact: true }).click();
  await page.getByRole('dialog').getByLabel('Alvos WAN autorizados', { exact: true }).fill('GE0/0/1, GE0/0/2');
  await page.getByRole('dialog').getByRole('button', { name: 'Salvar equipamento', exact: true }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  const lastRouterPatch = mock.state.requests.filter((r) => r.method === 'PATCH' && r.path.includes('/routers/')).at(-1);
  expect(lastRouterPatch.body.password).toBeUndefined();
  expect(lastRouterPatch.body.wanTargets).toEqual(['GE0/0/1', 'GE0/0/2']);

  await createdCard.click();
  await page.getByRole('button', { name: 'Testar conexão', exact: true }).click();
  await expect(page.getByText('Resultado da verificação de conexão:')).toBeVisible();
  await expect(page.getByText('Conexão validada').first()).toBeVisible();

  await page.goto('/#users');
  await page.getByRole('button', { name: 'Criar usuário', exact: true }).click();
  const userDialog = page.getByRole('dialog');
  await userDialog.getByLabel('Nome', { exact: true }).fill('Novo Operador');
  await userDialog.getByLabel('Usuário', { exact: true }).fill('novo.op');
  await userDialog.getByLabel('Perfil', { exact: true }).selectOption('company_member');
  await userDialog.getByLabel('Empresa', { exact: true }).selectOption('1');
  await userDialog.getByLabel('Perfil na empresa', { exact: true }).selectOption('operator');
  await userDialog.getByRole('button', { name: 'Criar usuário', exact: true }).click();
  await expect(page.getByText(/Entregue este convite/)).toBeVisible();
  await page.getByRole('button', { name: 'Concluir', exact: true }).click();

  const newRow = page.locator('tr').filter({ hasText: '@novo.op' });
  await newRow.getByRole('button', { name: 'Vínculos', exact: true }).click();
  const memberDialog = page.getByRole('dialog');
  await expect(memberDialog).toContainText('Empresa Alfa');
  await memberDialog.getByLabel('Adicionar empresa', { exact: true }).selectOption('2');
  await memberDialog.getByLabel('Perfil inicial', { exact: true }).selectOption('viewer');
  await memberDialog.getByRole('button', { name: 'Adicionar vínculo', exact: true }).click();
  await expect(memberDialog).toContainText('Empresa Beta');
});

test('company_member não monta nem consulta DNS mesmo em hash direto e preserva Segurança', async ({ page }) => {
  const mock = createMockServer({
    user: { id: 2, name: 'Operador Silva', username: 'silva', role: 'company_member', mfaEnabled: false },
    companies: [
      { id: 1, name: 'Empresa Alfa', active: true, role: 'operator' },
      { id: 2, name: 'Empresa Beta', active: true, role: 'viewer' },
    ],
  });
  await mock.install(page);

  await page.goto('/#dashboard');
  await expect(page.getByRole('heading', { name: 'Equipamentos', exact: true })).toBeVisible();
  await expect(page.locator('nav a')).toHaveText(['Equipamentos']);
  expect(mock.state.dnsRequests).toEqual([]);

  await page.goto('/#blocks');
  await expect(page.getByRole('heading', { name: 'Equipamentos', exact: true })).toBeVisible();
  expect(mock.state.dnsRequests).toEqual([]);

  await page.getByRole('button', { name: 'Segurança', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Segurança da conta', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Fechar janela', exact: true }).click();
});

test('viewer global mantém DNS e não acessa Empresas ou Equipamentos', async ({ page }) => {
  const mock = createMockServer({
    user: { id: 3, name: 'Leitor Global', username: 'leitor', role: 'viewer', mfaEnabled: false },
  });
  await mock.install(page);

  await page.goto('/#routers');
  await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible();
  await expect(page.locator('nav a')).toHaveText([
    'Dashboard',
    'Ranking',
    'Por usuário',
    'Por site',
    'Desempenho',
    'Bloqueados',
  ]);
  expect(mock.state.requests.some((r) => r.path === '/api/companies')).toBe(false);
});

test('troca de empresa descarta seleção/parâmetros/respostas antigas e viewer não vê ações de escrita', async ({ page }) => {
  const mock = createMockServer({
    user: { id: 2, name: 'Operador Silva', username: 'silva', role: 'company_member', mfaEnabled: false },
    companies: [
      { id: 1, name: 'Empresa Alfa', active: true, role: 'operator' },
      { id: 2, name: 'Empresa Beta', active: true, role: 'viewer' },
    ],
    delayByPath: {
      '/api/companies/1/routers': 80,
      '/api/companies/1/routers/10/connection-test': 200,
    },
  });
  await mock.install(page);

  await page.goto('/#routers');
  await page.getByLabel('Empresa', { exact: true }).selectOption('1');
  await page.locator('.router-card', { hasText: 'AR280 Matriz' }).click();

  await page.getByRole('button', { name: 'Redirecionar porta', exact: true }).click();
  const draftDialog = page.getByRole('dialog', { name: 'Redirecionar porta' });
  await draftDialog.getByLabel('Porta externa', { exact: true }).fill('8080');
  await draftDialog.getByLabel('IP interno', { exact: true }).fill('192.168.10.50');
  await draftDialog.getByLabel('Porta interna', { exact: true }).fill('80');
  await draftDialog.getByRole('button', { name: 'Cancelar', exact: true }).click();
  await expect(draftDialog).toHaveCount(0);

  // Fire delayed connection-test then switch company immediately
  await page.getByRole('button', { name: 'Testar conexão', exact: true }).click();
  await page.getByLabel('Empresa', { exact: true }).selectOption('2');
  await expect(page.getByText('AR280 Matriz')).toHaveCount(0);
  await expect(page.getByText('AR280 Filial')).toBeVisible();
  await page.waitForTimeout(250);
  await expect(page.getByText('Resultado da verificação de conexão:')).toHaveCount(0);

  await page.locator('.router-card', { hasText: 'AR280 Filial' }).click();
  await expect(page.getByText('Seu perfil nesta empresa é de leitor')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Testar conexão', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Limpar conntrack', exact: true })).toHaveCount(0);
  await expect(page.getByText('Tabela conntrack limpa')).toBeVisible();
});

test('cada ação tem um único botão, que abre direto o modal de confirmação', async ({ page }) => {
  const mock = createMockServer();
  await mock.install(page);
  await page.goto('/#routers');
  await page.getByLabel('Empresa', { exact: true }).selectOption('2');
  await page.locator('.router-card', { hasText: 'AR280 Filial' }).click();

  const clearButton = page.getByRole('button', { name: 'Limpar conntrack', exact: true });
  await expect(clearButton).toHaveCount(1);
  await clearButton.click();
  const dialog = page.getByRole('dialog', { name: 'Limpar conntrack' });
  await expect(dialog).toContainText('AR280 Filial');
  await expect(dialog).toContainText('Tem certeza');
  expect(mock.state.operationPayloads).toHaveLength(0);
  await dialog.getByRole('button', { name: 'Sim, limpar conntrack', exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(mock.state.operationPayloads).toMatchObject([{ type: 'conntrack_clear' }]);
  await expect(page.getByRole('button', { name: 'Limpar conntrack', exact: true })).toHaveCount(1);
});

test('confirmação com alvo/efeito, retry preserva payload congelado e mesma chave, histórico paginado e resolução admin', async ({ page }) => {
  const ops = Array.from({ length: 12 }, (_, idx) => ({
    id: 100 + idx,
    companyId: 1,
    routerId: 10,
    userId: 1,
    configVersion: 1,
    type: idx === 0 ? 'dmz' : 'conntrack_clear',
    parameters: idx === 0 ? { internalIp: '192.168.10.99', wan: 'GE0/0/1' } : {},
    status: idx === 0 ? 'inconclusive' : 'confirmed',
    createdAt: '2026-12-04T12:00:00.000Z',
    finishedAt: '2026-12-04T12:00:05.000Z',
    result: { summary: idx === 0 ? 'Timeout após envio' : 'Concluído' },
    resolution: null,
  }));

  const mock = createMockServer({
    failNextOperation: 'network',
    reauthRequired: true,
    operationsByRouter: { 10: ops, 11: [], 20: [] },
  });
  await mock.install(page);

  await page.goto('/#routers');
  await page.getByLabel('Empresa', { exact: true }).selectOption('1');
  await page.locator('.router-card', { hasText: 'AR280 Matriz' }).click();

  // Admin resolves the inconclusive operation first (with inline reauth)
  await expect(page.getByText(/Novas execuções ficam bloqueadas/)).toBeVisible();
  await page.getByRole('button', { name: 'Resolver', exact: true }).click();
  await page.getByRole('dialog').getByLabel('Justificativa', { exact: true }).fill('Confirmado manualmente no roteador');
  await page.getByRole('dialog').getByRole('button', { name: 'Registrar resolução', exact: true }).click();

  await expect(page.getByRole('heading', { name: 'Reautenticação necessária' })).toBeVisible();
  await page.getByRole('dialog').getByLabel('Senha atual', { exact: true }).fill('senha-admin');
  await page.getByRole('dialog').getByRole('button', { name: 'Confirmar identidade', exact: true }).click();

  await expect(page.getByText(/Confirmado manualmente no roteador/)).toBeVisible();

  // Verify pagination on history
  await expect(page.getByText('1–10 de 12 operações')).toBeVisible();
  await page.getByRole('button', { name: 'Próxima página', exact: true }).click();
  await expect(page.getByText('11–12 de 12 operações')).toBeVisible();

  // Execute port_forward: WAN inferred as GE0/0/1; network error -> retry keeps exact payload & key
  await page.getByRole('button', { name: 'Redirecionar porta', exact: true }).click();
  const pfDialog = page.getByRole('dialog', { name: 'Redirecionar porta' });
  await pfDialog.getByLabel('Protocolo', { exact: true }).selectOption('tcp');
  await pfDialog.getByLabel('Porta externa', { exact: true }).fill('8443');
  await pfDialog.getByLabel('IP interno', { exact: true }).fill('192.168.10.25');
  await pfDialog.getByLabel('Porta interna', { exact: true }).fill('443');

  await expect(pfDialog).toContainText('Empresa Alfa');
  await expect(pfDialog).toContainText('AR280 Matriz');
  await expect(pfDialog).toContainText('8443/TCP');
  await expect(pfDialog).toContainText('192.168.10.25:443');

  await pfDialog.getByRole('button', { name: 'Aplicar redirecionamento', exact: true }).click();
  await expect(pfDialog).toContainText(/reenviar com segurança/);

  // Retry inside the same modal preserves frozen payload & same idempotencyKey
  await pfDialog.getByRole('button', { name: 'Tentar de novo', exact: true }).click();
  await expect(page.getByText('Alteração confirmada').first()).toBeVisible();
  await expect(pfDialog).toHaveCount(0);

  expect(mock.state.operationPayloads).toHaveLength(2);
  expect(mock.state.operationPayloads[0]).toEqual(mock.state.operationPayloads[1]);
  expect(mock.state.operationPayloads[0].parameters).toEqual({
    protocol: 'tcp',
    externalPort: 8443,
    internalIp: '192.168.10.25',
    internalPort: 443,
    wan: 'GE0/0/1',
  });
  expect(typeof mock.state.operationPayloads[0].idempotencyKey).toBe('string');
  expect(mock.state.operationPayloads[0].idempotencyKey.length).toBeGreaterThan(8);

  // Execute DMZ with a new idempotency key
  await page.getByRole('button', { name: 'Configurar DMZ', exact: true }).click();
  const dmzDialog = page.getByRole('dialog', { name: 'Configurar DMZ' });
  await dmzDialog.getByLabel('IP interno de destino', { exact: true }).fill('192.168.10.77');
  await expect(dmzDialog).toContainText('192.168.10.77');
  await expect(dmzDialog).toContainText('Tem certeza');
  await dmzDialog.getByRole('button', { name: 'Sim, ativar DMZ', exact: true }).click();
  await expect(page.getByText('Configurar DMZ — Alteração confirmada')).toBeVisible();
  expect(mock.state.operationPayloads).toHaveLength(3);
  expect(mock.state.operationPayloads[2].idempotencyKey).not.toBe(
    mock.state.operationPayloads[0].idempotencyKey,
  );

  // Router with no available actions offers none
  await page.locator('.router-card', { hasText: 'MikroTik Novo' }).click();
  await expect(page.getByText(/Nenhuma ação operacional aprovada/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Limpar conntrack', exact: true })).toHaveCount(0);
  expect(await noOverflow(page)).toBe(true);
});
