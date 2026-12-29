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
            firmware: 'V600R026C00SPC100B529',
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
            firmware: 'V600R026C00SPC100B529',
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
    // Regras criadas pelo painel e lidas ao vivo do equipamento, por equipamento.
    managedRulesByRouter: structuredClone(initialState.managedRulesByRouter ?? {}),
    // Quantas leituras seguidas de um equipamento devem falhar (erro sanitizado do servidor).
    managedRulesFailures: { ...(initialState.managedRulesFailures ?? {}) },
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
        router.firmware = router.brand === 'huawei' ? 'V600R026C00SPC100B529' : '7.16.1';
        return route.fulfill({ json: router });
      }

      const rulesMatch = path.match(/^\/api\/companies\/(\d+)\/routers\/(\d+)\/managed-rules$/);
      if (rulesMatch && method === 'GET') {
        const rid = Number(rulesMatch[2]);
        if (state.managedRulesFailures[rid] > 0) {
          state.managedRulesFailures[rid] -= 1;
          return route.fulfill({
            status: 502,
            json: {
              error:
                'Não foi possível ler as regras do equipamento. Verifique a conexão e tente de novo.',
            },
          });
        }
        return route.fulfill({
          json: state.managedRulesByRouter[rid] ?? {
            available: false,
            portForwards: [],
            dmz: [],
            divergent: 0,
            readAt: null,
          },
        });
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

        // Desfazer tira a regra do equipamento simulado; a lista só muda numa nova leitura.
        const rules = state.managedRulesByRouter[rid];
        let summary = 'Regra aplicada e verificada';
        if (body.type === 'port_forward_remove' && rules) {
          rules.portForwards = rules.portForwards.filter(
            (rule) =>
              !(
                rule.protocol === body.parameters.protocol &&
                rule.externalPort === body.parameters.externalPort &&
                rule.internalIp === body.parameters.internalIp &&
                rule.internalPort === body.parameters.internalPort &&
                rule.wan === body.parameters.wan
              ),
          );
          summary = 'Redirecionamento de porta removido e verificado.';
        }
        if (body.type === 'dmz_remove' && rules) {
          rules.dmz = rules.dmz.filter(
            (rule) =>
              !(rule.internalIp === body.parameters.internalIp && rule.wan === body.parameters.wan),
          );
          summary = 'DMZ desativada e verificada.';
        }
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
          result: { summary },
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

// ---------------------------------------------------------------------------
// Regras ativas no equipamento e desfazer (um único botão por regra)
// ---------------------------------------------------------------------------

const PF_RULE = {
  protocol: 'tcp',
  externalPort: 18080,
  internalIp: '10.10.10.253',
  internalPort: 8080,
  wan: 'ether2',
};
const DMZ_RULE = { internalIp: '10.10.10.253', wan: 'ether2' };
const PF_TEXT = '18080/TCP → 10.10.10.253:8080 · WAN ether2';
const DMZ_TEXT = 'DMZ → 10.10.10.253 · WAN ether2';
const REMOVAL_ACTIONS = ['port_forward_remove', 'dmz_remove'];

function benchRouter(overrides = {}) {
  return {
    id: 12,
    companyId: 1,
    name: 'MikroTik Bancada',
    brand: 'mikrotik',
    model: 'RB750Gr3',
    managementHost: '192.168.99.38',
    managementPort: 443,
    transport: 'https',
    username: 'corz-panel',
    firmware: '7.24.7 (long-term)',
    active: true,
    configVersion: 1,
    hasCredential: true,
    lanNetworks: ['10.10.10.0/24'],
    wanTargets: ['ether2'],
    connectionStatus: 'valid',
    connectionTestedAt: '2026-12-08T12:00:00.000Z',
    connectionTestedVersion: 1,
    availableActions: ['conntrack_clear', 'port_forward', 'dmz', ...REMOVAL_ACTIONS],
    ...overrides,
  };
}

function removalMock(initialState = {}) {
  return createMockServer({
    routersByCompany: { 1: [benchRouter(initialState.router)], 2: [] },
    operationsByRouter: initialState.operationsByRouter ?? { 12: [] },
    managedRulesByRouter: initialState.managedRulesByRouter ?? {
      12: {
        available: true,
        portForwards: [PF_RULE],
        dmz: [DMZ_RULE],
        divergent: 0,
        readAt: '2026-12-08T12:00:00.000Z',
      },
    },
    ...Object.fromEntries(
      Object.entries(initialState).filter(
        ([key]) => !['router', 'operationsByRouter', 'managedRulesByRouter'].includes(key),
      ),
    ),
  });
}

// Erros do console do navegador; "Failed to load resource" só é esperado quando o próprio
// cenário provoca uma resposta HTTP de erro ou uma conexão derrubada.
function watchConsole(page) {
  const errors = [];
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  page.on('pageerror', (error) => errors.push(`pageerror: ${error.message}`));
  return {
    unexpected: () => errors.filter((text) => !text.startsWith('Failed to load resource')),
  };
}

async function openBenchRouter(page, { companyId = '1' } = {}) {
  await page.goto('/#routers');
  await page.getByLabel('Empresa', { exact: true }).selectOption(companyId);
  await page.locator('.router-card', { hasText: 'MikroTik Bancada' }).click();
  await expect(
    page.getByRole('heading', { name: 'Regras ativas no equipamento' }),
  ).toBeVisible();
}

const rulesRequests = (mock) =>
  mock.state.requests.filter((r) => r.method === 'GET' && r.path.endsWith('/managed-rules'));

test('regras ativas listam o que o painel criou, com um único botão por regra, e desfazer atualiza a lista e o histórico', async ({ page }) => {
  const consoleWatch = watchConsole(page);
  const mock = removalMock();
  await mock.install(page);
  await openBenchRouter(page);

  // A lista vem da leitura ao vivo e diz que o que foi criado fora do painel não aparece.
  const rules = page.getByRole('list', { name: 'Regras criadas pelo painel' });
  await expect(rules.getByRole('listitem')).toHaveCount(2);
  await expect(rules).toContainText(PF_TEXT);
  await expect(rules).toContainText(DMZ_TEXT);
  await expect(page.getByText(/Regras criadas fora do painel não aparecem aqui e não são alteradas/)).toBeVisible();
  expect(rulesRequests(mock)).toHaveLength(1);

  // Desfazer não é botão de "Ações operacionais": ali ficam só as ações de criação.
  const actions = page.getByRole('group', { name: 'Ações disponíveis' });
  await expect(actions.getByRole('button')).toHaveCount(3);
  await expect(actions).not.toContainText('Remover');
  await expect(actions).not.toContainText('Desativar DMZ');
  await expect(page.locator('.router-card', { hasText: 'MikroTik Bancada' })).toContainText('3 ações');

  // Um botão por regra: "Remover" no redirecionamento e "Desativar" na DMZ.
  const pfItem = rules.getByRole('listitem').filter({ hasText: PF_TEXT });
  const dmzItem = rules.getByRole('listitem').filter({ hasText: DMZ_TEXT });
  await expect(pfItem.getByRole('button')).toHaveCount(1);
  await expect(pfItem.getByRole('button')).toHaveText('Remover');
  await expect(dmzItem.getByRole('button')).toHaveCount(1);
  await expect(dmzItem.getByRole('button')).toHaveText('Desativar');
  await expect(page.getByRole('button', { name: /^Remover redirecionamento/ })).toHaveCount(1);
  await expect(page.getByRole('button', { name: /^Desativar DMZ/ })).toHaveCount(1);

  // Clicar abre direto o modal de confirmação, sem etapa extra nem outro botão.
  await pfItem.getByRole('button').click();
  const pfDialog = page.getByRole('dialog', { name: 'Remover redirecionamento' });
  await expect(pfDialog).toContainText('Empresa Alfa');
  await expect(pfDialog).toContainText('MikroTik Bancada');
  await expect(pfDialog).toContainText('18080/TCP');
  await expect(pfDialog).toContainText('10.10.10.253:8080');
  await expect(pfDialog).toContainText('Efeito:');
  await expect(pfDialog).toContainText('regras criadas fora dele não são alteradas');
  await expect(pfDialog).toContainText('Tem certeza de que deseja remover este redirecionamento?');
  expect(mock.state.operationPayloads).toHaveLength(0);

  // Cancelar não envia nada.
  await pfDialog.getByRole('button', { name: 'Cancelar', exact: true }).click();
  await expect(pfDialog).toHaveCount(0);
  expect(mock.state.operationPayloads).toHaveLength(0);

  await pfItem.getByRole('button').click();
  await pfDialog.getByRole('button', { name: 'Sim, remover redirecionamento', exact: true }).click();
  await expect(pfDialog).toHaveCount(0);
  expect(mock.state.operationPayloads).toHaveLength(1);
  expect(mock.state.operationPayloads[0]).toMatchObject({
    type: 'port_forward_remove',
    parameters: PF_RULE,
  });
  expect(typeof mock.state.operationPayloads[0].idempotencyKey).toBe('string');

  // A lista é relida e o histórico mostra a remoção, sem botão de desfazer no histórico.
  await expect(rules.getByRole('listitem')).toHaveCount(1);
  await expect(rules).not.toContainText(PF_TEXT);
  await expect(rules).toContainText(DMZ_TEXT);
  expect(rulesRequests(mock)).toHaveLength(2);
  await expect(page.getByRole('cell', { name: 'Remover redirecionamento', exact: true })).toBeVisible();
  await expect(page.getByRole('cell', { name: PF_TEXT, exact: true })).toBeVisible();
  await expect(page.getByText('Remover redirecionamento — Alteração confirmada')).toBeVisible();
  await expect(page.getByRole('table').getByRole('button')).toHaveCount(0);

  // DMZ: mesmo padrão, com texto próprio.
  await dmzItem.getByRole('button').click();
  const dmzDialog = page.getByRole('dialog', { name: 'Desativar DMZ' });
  await expect(dmzDialog).toContainText('exceções da porta de gerência');
  await expect(dmzDialog).toContainText('Tem certeza de que deseja desativar a DMZ?');
  await dmzDialog.getByRole('button', { name: 'Sim, desativar DMZ', exact: true }).click();
  await expect(dmzDialog).toHaveCount(0);
  expect(mock.state.operationPayloads[1]).toMatchObject({ type: 'dmz_remove', parameters: DMZ_RULE });

  await expect(page.getByText('Nenhuma regra criada pelo painel neste equipamento.')).toBeVisible();
  await expect(rules).toHaveCount(0);
  await expect(page.getByRole('cell', { name: 'Desativar DMZ', exact: true })).toBeVisible();
  expect(rulesRequests(mock)).toHaveLength(3);
  expect(await noOverflow(page)).toBe(true);
  expect(consoleWatch.unexpected()).toEqual([]);
});

test('Atualizar da página relê as regras no equipamento', async ({ page }) => {
  const consoleWatch = watchConsole(page);
  const mock = removalMock();
  await mock.install(page);
  await openBenchRouter(page);
  await expect(page.getByText(PF_TEXT)).toBeVisible();
  expect(rulesRequests(mock)).toHaveLength(1);

  // Alguém removeu tudo direto no equipamento: a nova leitura mostra o estado vazio.
  mock.state.managedRulesByRouter[12].portForwards = [];
  mock.state.managedRulesByRouter[12].dmz = [];
  await page.getByRole('button', { name: 'Atualizar', exact: true }).click();
  await expect(page.getByText('Nenhuma regra criada pelo painel neste equipamento.')).toBeVisible();
  expect(rulesRequests(mock)).toHaveLength(2);

  mock.state.managedRulesByRouter[12].portForwards = [{ ...PF_RULE, externalPort: 2222, internalPort: 22 }];
  await page.getByRole('button', { name: 'Atualizar', exact: true }).click();
  await expect(page.getByText('2222/TCP → 10.10.10.253:22 · WAN ether2')).toBeVisible();
  expect(rulesRequests(mock)).toHaveLength(3);
  expect(consoleWatch.unexpected()).toEqual([]);
});

test('enquanto relê o equipamento, a tela não mostra a lista antiga como atual', async ({ page }) => {
  const consoleWatch = watchConsole(page);
  const mock = removalMock();
  await mock.install(page);
  // A leitura real leva alguns segundos: segura a resposta até o teste liberar.
  let gate = Promise.resolve();
  const holdNextReading = () => {
    let release;
    gate = new Promise((resolve) => { release = resolve; });
    return release;
  };
  await page.route('**/managed-rules', async (route) => {
    await gate;
    await route.fallback();
  });

  // Equipamento recém-cadastrado: sem teste válido, o servidor responde "indisponível".
  const afterTest = mock.state.managedRulesByRouter[12];
  delete mock.state.managedRulesByRouter[12];
  await openBenchRouter(page);
  const reading = page.getByText('Lendo as regras do equipamento…');
  const unavailable = page.getByText('A leitura das regras do painel não está disponível para este equipamento.');
  await expect(unavailable).toBeVisible();

  mock.state.managedRulesByRouter[12] = afterTest;
  let release = holdNextReading();
  await page.getByRole('button', { name: 'Testar conexão', exact: true }).click();
  await expect(page.getByText('Resultado da verificação de conexão:')).toBeVisible();
  await expect(reading).toBeVisible();
  await expect(unavailable).toHaveCount(0);
  release();
  await expect(page.getByText(PF_TEXT)).toBeVisible();
  await expect(reading).toHaveCount(0);

  // Depois de desfazer, a regra removida não continua na lista com o botão ativo.
  release = holdNextReading();
  await page.getByRole('button', { name: /^Remover redirecionamento/ }).click();
  await page.getByRole('button', { name: 'Sim, remover redirecionamento', exact: true }).click();
  await expect(page.getByText('Remover redirecionamento — Alteração confirmada')).toBeVisible();
  await expect(reading).toBeVisible();
  await expect(page.getByRole('button', { name: /^Remover redirecionamento/ })).toHaveCount(0);
  release();
  await expect(page.getByRole('list', { name: 'Regras criadas pelo painel' }).getByRole('listitem')).toHaveCount(1);
  expect(consoleWatch.unexpected()).toEqual([]);
});

test('leitor vê as regras ativas sem nenhum botão de desfazer', async ({ page }) => {
  const consoleWatch = watchConsole(page);
  const mock = removalMock({
    user: { id: 2, name: 'Leitora Souza', username: 'souza', role: 'company_member', mfaEnabled: false },
    companies: [{ id: 1, name: 'Empresa Alfa', active: true, role: 'viewer' }],
  });
  await mock.install(page);
  await openBenchRouter(page);

  const rules = page.getByRole('list', { name: 'Regras criadas pelo painel' });
  await expect(rules).toContainText(PF_TEXT);
  await expect(rules).toContainText(DMZ_TEXT);
  await expect(page.getByText('Seu perfil nesta empresa é de leitor')).toBeVisible();
  await expect(rules.getByRole('button')).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Remover/ })).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Desativar/ })).toHaveCount(0);
  expect(await noOverflow(page)).toBe(true);
  expect(consoleWatch.unexpected()).toEqual([]);
});

test('sem a ação de desfazer publicada a lista aparece sem botões', async ({ page }) => {
  const consoleWatch = watchConsole(page);
  const mock = removalMock({
    router: { availableActions: ['conntrack_clear', 'port_forward', 'dmz'] },
  });
  await mock.install(page);
  await openBenchRouter(page);
  const rules = page.getByRole('list', { name: 'Regras criadas pelo painel' });
  await expect(rules).toContainText(PF_TEXT);
  await expect(rules.getByRole('button')).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Remover/ })).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Desativar/ })).toHaveCount(0);
  expect(consoleWatch.unexpected()).toEqual([]);
});

test('equipamento sem suporte à leitura avisa sem erro técnico e sem botões de desfazer', async ({ page }) => {
  const consoleWatch = watchConsole(page);
  const mock = createMockServer();
  await mock.install(page);
  await page.goto('/#routers');
  await page.getByLabel('Empresa', { exact: true }).selectOption('1');
  await page.locator('.router-card', { hasText: 'AR280 Matriz' }).click();

  await expect(
    page.getByText('A leitura das regras do painel não está disponível para este equipamento.'),
  ).toBeVisible();
  await expect(page.getByRole('list', { name: 'Regras criadas pelo painel' })).toHaveCount(0);
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Remover/ })).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Desativar/ })).toHaveCount(0);
  // Huawei continua só com as três ações de criação.
  await expect(
    page.getByRole('group', { name: 'Ações disponíveis' }).getByRole('button'),
  ).toHaveCount(3);
  expect(rulesRequests(mock)).toHaveLength(1);
  expect(consoleWatch.unexpected()).toEqual([]);
});

test('erro de leitura mostra mensagem sanitizada com nova tentativa e não derruba o restante da tela', async ({ page }) => {
  const consoleWatch = watchConsole(page);
  const mock = removalMock({ managedRulesFailures: { 12: 1 } });
  await mock.install(page);
  await page.goto('/#routers');
  await page.getByLabel('Empresa', { exact: true }).selectOption('1');
  await page.locator('.router-card', { hasText: 'MikroTik Bancada' }).click();

  const section = page.locator('section', {
    has: page.getByRole('heading', { name: 'Regras ativas no equipamento' }),
  });
  await expect(section.getByRole('alert')).toContainText(
    'Não foi possível ler as regras do equipamento. Verifique a conexão e tente de novo.',
  );
  await expect(section.getByRole('list', { name: 'Regras criadas pelo painel' })).toHaveCount(0);
  // Nenhuma pista técnica no erro; histórico e ações continuam funcionando.
  await expect(section).not.toContainText(/password|ECONN|stack|192\.168\.99\.38/i);
  await expect(page.getByRole('heading', { name: 'Histórico de operações' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Limpar conntrack', exact: true })).toBeVisible();

  await section.getByRole('button', { name: 'Tentar novamente', exact: true }).click();
  await expect(section.getByRole('alert')).toHaveCount(0);
  await expect(section.getByRole('list', { name: 'Regras criadas pelo painel' })).toContainText(PF_TEXT);
  expect(rulesRequests(mock)).toHaveLength(2);
  expect(consoleWatch.unexpected()).toEqual([]);
});

test('erro na remoção mantém o modal aberto com "Tentar de novo" e reenvia o mesmo pedido', async ({ page }) => {
  const consoleWatch = watchConsole(page);
  const mock = removalMock({ failNextOperation: 'network' });
  await mock.install(page);
  await openBenchRouter(page);

  await page.getByRole('button', { name: /^Remover redirecionamento/ }).click();
  const dialog = page.getByRole('dialog', { name: 'Remover redirecionamento' });
  await dialog.getByRole('button', { name: 'Sim, remover redirecionamento', exact: true }).click();

  // O modal continua aberto, a regra continua na lista e o botão vira "Tentar de novo".
  await expect(dialog).toContainText(/reenviar com segurança/);
  await expect(dialog.getByRole('alert')).toBeVisible();
  await expect(page.getByRole('list', { name: 'Regras criadas pelo painel' })).toContainText(PF_TEXT);
  await dialog.getByRole('button', { name: 'Tentar de novo', exact: true }).click();
  await expect(dialog).toHaveCount(0);

  expect(mock.state.operationPayloads).toHaveLength(2);
  expect(mock.state.operationPayloads[0]).toEqual(mock.state.operationPayloads[1]);
  expect(mock.state.operationPayloads[0]).toMatchObject({
    type: 'port_forward_remove',
    parameters: PF_RULE,
  });
  await expect(page.getByRole('list', { name: 'Regras criadas pelo painel' })).not.toContainText(PF_TEXT);
  await expect(page.getByText('Remover redirecionamento — Alteração confirmada')).toBeVisible();
  expect(await noOverflow(page)).toBe(true);
  expect(consoleWatch.unexpected()).toEqual([]);
});

test('desfazer exige reautenticação forte e retoma a confirmação depois dela', async ({ page }) => {
  const consoleWatch = watchConsole(page);
  const mock = removalMock({ reauthRequired: true });
  await mock.install(page);
  await openBenchRouter(page);

  await page.getByRole('button', { name: /^Desativar DMZ/ }).click();
  const dialog = page.getByRole('dialog', { name: 'Desativar DMZ' });
  await dialog.getByRole('button', { name: 'Sim, desativar DMZ', exact: true }).click();

  await expect(page.getByRole('heading', { name: 'Reautenticação necessária' })).toBeVisible();
  await page.getByRole('dialog').getByLabel('Senha atual', { exact: true }).fill('senha-admin');
  await page.getByRole('dialog').getByRole('button', { name: 'Confirmar identidade', exact: true }).click();

  await expect(page.getByText('Desativar DMZ — Alteração confirmada')).toBeVisible();
  expect(mock.state.operationPayloads).toHaveLength(2);
  expect(mock.state.operationPayloads[0]).toEqual(mock.state.operationPayloads[1]);
  expect(mock.state.operationPayloads[1]).toMatchObject({ type: 'dmz_remove', parameters: DMZ_RULE });
  await expect(page.getByRole('list', { name: 'Regras criadas pelo painel' })).not.toContainText(DMZ_TEXT);
  expect(consoleWatch.unexpected()).toEqual([]);
});

test('operação em execução ou inconclusiva pendente desabilita os botões de desfazer', async ({ page }) => {
  const consoleWatch = watchConsole(page);
  const mock = removalMock({
    operationsByRouter: {
      12: [
        {
          id: 300,
          companyId: 1,
          routerId: 12,
          userId: 1,
          configVersion: 1,
          type: 'port_forward_remove',
          parameters: PF_RULE,
          status: 'inconclusive',
          createdAt: '2026-12-08T11:00:00.000Z',
          finishedAt: '2026-12-08T11:00:05.000Z',
          result: { summary: 'Alteração enviada, mas a verificação positiva não confirmou o estado esperado.' },
          resolution: null,
        },
      ],
    },
  });
  await mock.install(page);
  await openBenchRouter(page);

  await expect(page.getByText(/Novas execuções ficam bloqueadas/)).toBeVisible();
  await expect(page.getByRole('button', { name: /^Remover redirecionamento/ })).toBeDisabled();
  await expect(page.getByRole('button', { name: /^Desativar DMZ/ })).toBeDisabled();
  // A própria lista continua sendo lida e exibida.
  await expect(page.getByRole('list', { name: 'Regras criadas pelo painel' })).toContainText(PF_TEXT);
  expect(mock.state.operationPayloads).toHaveLength(0);
  expect(consoleWatch.unexpected()).toEqual([]);
});

test('histórico mostra o rótulo e a mensagem da operação interrompida antes do envio, sem bloquear nem pedir resolução', async ({ page }) => {
  const mock = createMockServer({
    operationsByRouter: {
      10: [
        {
          id: 400,
          companyId: 1,
          routerId: 10,
          userId: 1,
          configVersion: 1,
          type: 'port_forward',
          parameters: { protocol: 'tcp', externalPort: 8443, internalIp: '192.168.10.25', internalPort: 443, wan: 'GE0/0/1' },
          status: 'failed',
          createdAt: '2026-12-08T11:00:00.000Z',
          finishedAt: '2026-12-08T11:00:05.000Z',
          result: {
            ok: false,
            code: 'interrupted_before_send',
            message: 'O servidor parou antes de enviar a alteração; nada foi aplicado no equipamento.',
            reconciled: true,
          },
          resolution: null,
        },
      ],
      11: [],
      20: [],
    },
  });
  await mock.install(page);

  await page.goto('/#routers');
  await page.getByLabel('Empresa', { exact: true }).selectOption('1');
  await page.locator('.router-card', { hasText: 'AR280 Matriz' }).click();

  await expect(page.getByText('Falhou', { exact: true })).toBeVisible();
  await expect(
    page.getByText(/Interrompida antes do envio — O servidor parou antes de enviar a alteração; nada foi aplicado no equipamento\./),
  ).toBeVisible();
  // Falha definitiva: não há resolução pendente nem aviso de bloqueio.
  await expect(page.getByRole('button', { name: 'Resolver', exact: true })).toHaveCount(0);
  await expect(page.getByText(/Novas execuções ficam bloqueadas/)).toHaveCount(0);
});
