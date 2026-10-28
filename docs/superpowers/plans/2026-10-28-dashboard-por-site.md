# Dashboard top 10 e consulta por site

O usuário pediu um dashboard com 10 cards dos sites mais acessados. Clicar num card abre um menu novo, inverso de "Por usuário": seleciona-se o site (já com o período do dashboard) e vê-se quais dispositivos o acessaram, quantas vezes e o horário do último acesso.

## Decisões aprovadas

- **Dashboard é a página inicial** e o primeiro item do menu. O "Ranking" (lista completa com busca) continua como está.
- **Dashboard só filtra por período.** O top 10 é da rede inteira; o filtro de dispositivo não aparece nem é levado para a página por site.
- **Página por site mostra a coluna "Bloqueadas"**, para identificar quem tentou acessar um site bloqueado.
- Contagens são consultas DNS, não visitas. A coluna se chama "Consultas", como no resto do painel.

## Fluxo

```
Dashboard (#dashboard)                    Por site (#site?domain=youtube.com&range=7d)
┌ Período: [Últimos 7 dias] ┐              ┌ Período: [Últimos 7 dias]  Site: [youtube.com ▾] ┐
│ ┌──1──┐ ┌──2──┐ ... ┌──5──┐ │  clique →   │ youtube.com · 1.240 consultas · 6 dispositivos     │
│ └─────┘ └─────┘     └─────┘ │             │ Dispositivo       Consultas  Bloqueadas  Último    │
│ ┌──6──┐ ...         ┌─10──┐ │             │ Ana (192.168.112.20)   812        0   28/10 14:32  │
└─────────────────────────────┘             │ TV Sala (…112.31)      301        4   28/10 13:05  │
```

## Backend

- **`server/db.mjs`, nova função `siteClients(filters, now)`:**
  - Valida `filters.domain`: string, de 1 a 253 caracteres, em minúsculas. Caso contrário, `badRequest('Site inválido.')`.
  - Reaproveita `filter()` ignorando `client`.
  - Consulta servida pelo índice existente `queries_domain(domain,time_ms)`:
    ```sql
    SELECT client, MAX(client_name) name, COUNT(*) queries, SUM(blocked) blocked, MAX(time_ms) lastMs
    FROM queries WHERE time_ms>=? AND time_ms<? AND domain=?
    GROUP BY client ORDER BY queries DESC, client ASC LIMIT 500
    ```
  - Nomes resolvidos como em `clients()`: `clientDirectory[id] || client_name || id`.
  - Retorna `{domain, items:[{id,name,queries,blocked,lastSeen}], totals:{queries,blocked,clients}, period}`.
- **`server/app.mjs`:** `api.get("/site-clients", …)` junto de `/overview`, protegida pelo `auth.requireUser` (admin e leitor). Inclui `isBlocked` com a mesma lógica de `/domains`.
- **`docs/api.md`:** documentar o endpoint e os filtros `domain`, `range`, `from`, `to`.

## Frontend

- **`src/App.jsx`:**
  - `pages` ganha `dashboard: { title: 'Dashboard', icon: LayoutGrid }` (primeiro item e padrão de `currentPage()`) e `site: { title: 'Por site', icon: Globe }`.
  - `currentPage()` lê hash com query (`#site?domain=…&range=…&from=…&to=…`), mantendo F5 e o botão voltar.
  - Estados `dashboardFilters` e `siteFilters` (`{range, from, to, site}`), no padrão de `clientFilters`.
- **`src/pages/Dashboard.jsx` (novo):**
  - Busca `/overview` com o período, sem `client`, e usa `topDomains`.
  - 10 cards como `<a href="#site?...">` com posição, domínio, consultas, selo "Bloqueado" e último acesso. Links reais: teclado e nova aba funcionam sem código extra.
  - Estados vazio e de carregamento com `Empty` e `Loading`.
- **`src/pages/Sites.jsx` (novo):**
  - Filtro de período e campo de site com sugestões: input com `datalist` alimentado por `/domains?search=…&pageSize=20` com debounce (um `<select>` só mostraria o topo da lista).
  - Sem site escolhido, estado vazio igual ao de "Por usuário".
  - Com site: resumo (consultas e dispositivos) e tabela Dispositivo (nome + IP), Consultas, Bloqueadas, Último acesso (`dateTime`, horário de Brasília).
  - Admin vê "Bloquear site", reaproveitando `onBlock`.
- **`src/components.jsx`:** `Filters` ganha a prop `showClient` (padrão `true`) para esconder o seletor de dispositivo.
- **`src/styles.css`:** grade `.site-cards` com 5 colunas no desktop, 2 até 900px e 1 até 520px; hover e `:focus-visible`; sem rolagem horizontal.

## Testes

- **`tests/server.test.mjs`:** consultas de 3 dispositivos em 2 domínios. Conferir agrupamento, contagem, bloqueadas e `lastSeen`; filtro de período excluindo registros antigos; nome vindo do `clientDirectory`; erro sem `domain` e com mais de 253 caracteres.
- **`e2e/sites.spec.js`:** API mockada no padrão de `clients.spec.js`. Conferir:
  - dashboard abre por padrão e mostra 10 cards;
  - mudar para 7 dias e clicar no 3º card leva a `#site` com o site preenchido e o período mantido;
  - a requisição a `/api/site-clients` sai com `domain` e `range`, sem `client`;
  - tabela com a coluna Bloqueadas;
  - leitor não vê o botão de bloquear;
  - sem overflow em desktop e celular.

## Execução

- [ ] Função `siteClients` em `db.mjs` com testes de servidor.
- [ ] Rota `/site-clients` e atualização de `docs/api.md`.
- [ ] Prop `showClient` no `Filters` e navegação por hash com query no `App.jsx`.
- [ ] `Dashboard.jsx` como página inicial e CSS dos cards.
- [ ] `Sites.jsx` com campo de site, tabela e ação de bloquear para admin.
- [ ] E2E em desktop e celular.
- [ ] `npm test`, `npm run build` e `npm run test:e2e` passando; commit.
