# Gráficos no dashboard e desempenho do DNS

O usuário pediu gráficos para dar mais valor ao produto: uma pizza com os 5 sites mais acessados numa faixa de horário (por exemplo, das 8h às 11h30) e mais 3 gráficos à escolha. Pediu também uma área que mostre em quantos milissegundos o DNS respondeu.

## Viabilidade (conferida em 05/11/2026)

Leitura direta da instância `srv-thanos` (resolvedor DNS v0.107.79), sem gravar nada:

- **`/querylog`** traz por consulta `elapsedMs`, `cached` e `upstream`. Exemplos: `me.jsuol.com` em 32 ms via `8.8.8.8:53`; `www.google.com` em 0,08 ms vindo do cache. A especificação oficial descreve `elapsedMs` como texto, mas a instância envia número (`27.741614000000002`). O código aceita os dois.
- **`/stats`** traz `avg_processing_time` (0,0439 s, o mesmo valor da tela do resolvedor DNS) e `top_upstreams_avg_time`. Esses valores cobrem só o intervalo das estatísticas (1 dia) e não filtram por período nem por dispositivo, por isso a base é o `querylog`.
- **O painel já recebe esses campos.** `normalize()` em `server/sync.mjs` usa os três no hash de identidade, mas não os grava. O trabalho principal é guardá-los.
- **Achado real:** nas últimas 24 h, o servidor DNS `tls://dns.google:853` teve média de 93 ms, contra 45 ms do `8.8.8.8:53`.
- **`/blocked_services/all`** tem 139 apps com `id`, `name`, `icon_svg`, `rules` e `group_id`. 2.344 das 2.395 regras seguem o formato `||dominio^`.
- **Desempenho:** consultas testadas em SQLite com 1,1 milhão de linhas sintéticas (90 dias a cerca de 12 mil consultas por dia), janela de 30 dias:

| Consulta | Tempo |
|---|---|
| Pizza das 08:00 às 11:30 | 69 ms |
| Mapa de calor | 128 ms |
| Top dispositivos | 309 ms |
| Latência por hora | 209 ms |
| p95 da latência | 624 ms |

## Decisões aprovadas

- **Perfis.** O leitor vê o dashboard completo. O admin também edita a lista de domínios ocultos, porque ela muda o que todos veem (mesma regra de bloquear site).

| Ação | Leitor | Admin |
|---|---|---|
| Dashboard completo: top 10, roscas, mapa de calor, dispositivos | Sim | Sim |
| Filtro "Das/Até" e clique no mapa de calor | Sim | Sim |
| Página "Desempenho" | Sim | Sim |
| Ver a lista de domínios ocultos e usar "Mostrar tudo" (não grava nada) | Sim | Sim |
| Editar a lista de domínios ocultos | Não | Sim |

  As rotas de leitura (`/insights`, `/latency`, `GET /hidden-domains`) usam `auth.requireUser`. Só `PUT /hidden-domains` usa `auth.requireAdmin`. As rotas antigas não mudam.
- **Recuperar o histórico de latência.** A coleta relê os últimos **7 dias** do resolvedor DNS uma única vez (cerca de 84 mil consultas, uma execução). Ir até 90 dias é possível: a coleta se divide em cerca de 3 execuções e mostra o aviso de limite de páginas até terminar.
- **Domínios ocultos nas pizzas.** A lista é editável e já vem preenchida. As consultas desses domínios saem do total da pizza. O card avisa "N consultas de sistema ocultas" e oferece "Mostrar tudo".
- Contagens continuam sendo consultas DNS, não visitas.

## Fluxo

```
Dashboard (#dashboard?range=7d&hourFrom=08:00&hourTo=11:30)
┌ Período: [Últimos 7 dias]  Das: [08:00]  Até: [11:30]  [limpar] ┐
│ ┌──1──┐ ┌──2──┐ ... ┌─10──┐   ← top 10 atual, respeitando a faixa │
│ ┌ Sites (top 5) ──────┐ ┌ Aplicativos ───────────┐                │
│ │  (rosca + Outros)   │ │  (rosca + Outros)       │                │
│ │  Domínios ocultos(8)│ │  62% das consultas      │                │
│ └─────────────────────┘ └─────────────────────────┘                │
│ ┌ Uso por hora e dia da semana (ignora a faixa) ────────────────┐ │
│ │ seg ▢▢▢▢▢▢▢▢■■■■■■■■■■▢▢▢▢▢▢   clique numa hora → Das/Até      │ │
│ └───────────────────────────────────────────────────────────────┘ │
│ ┌ Dispositivos que mais consultam ──────────────────────────────┐ │
│ │ Ana (192.168.112.20)  ████████████ 812   clique → Por usuário  │ │
└───────────────────────────────────────────────────────────────────┘

Desempenho (#performance?range=24h)
┌ Período: [Últimas 24 horas]  Dispositivo: [Todos] ┐
│ [Média sem cache 44 ms] [p95 120 ms] [Cache 58%] [Média geral 19 ms] │
│ Tempo médio de resposta (ms) ─────────────────────────────────────── │
│ Servidor DNS              Média   Respostas                          │
│ 8.8.8.8:53                45 ms   4.277                              │
│ tls://dns.google:853      93 ms   2.006                              │
│ Sites mais lentos de resolver (mínimo de 20 consultas)               │
│ O que esse número mede: tempo do resolvedor DNS para resolver o nome.       │
└──────────────────────────────────────────────────────────────────────┘
```

## Fase 1: guardar a latência (~1 dia)

Publicar esta fase antes das outras: os dados se acumulam enquanto as telas ficam prontas.

- **`server/sync.mjs`, `normalize()`:**
  - `elapsedMs`: `Number(entry.elapsedMs)` se for número ou texto finito entre 0 e 60.000; caso contrário, `null`.
  - `cached`: `true`/`false` quando booleano; caso contrário, `null`.
  - `upstream`: texto de até 256 caracteres; caso contrário, `null`.
  - O hash de identidade não muda (já inclui os três campos).
- **`server/db.mjs`, migração:** adicionar `elapsed_ms REAL`, `cached INTEGER` e `upstream TEXT` quando ausentes em `PRAGMA table_info(queries)`, no padrão de `expected_count`. Ao criar as colunas, gravar `state.latencyBackfill = {pending: true}`.
- **`server/db.mjs`, gravação:** `importPage` e `commitStage` passam a usar:
  ```sql
  INSERT INTO queries(...) VALUES(...)
  ON CONFLICT(identity,occurrence) DO UPDATE SET
    elapsed_ms=COALESCE(queries.elapsed_ms,excluded.elapsed_ms),
    cached=COALESCE(queries.cached,excluded.cached),
    upstream=COALESCE(queries.upstream,excluded.upstream)
  ```
  A contagem devolvida continua contando só linhas novas (contar antes ou usar `RETURNING`).
- **`server/sync.mjs`, recuperação:** com `latencyBackfill.pending`, o novo checkpoint usa `lowerBound = max(cutoff, agora − 7 dias)` no lugar da marca d'água anterior. A identidade é a mesma, então o upsert preenche as linhas existentes sem duplicar. Ao concluir `commitStage`, gravar `latencyBackfill = {pending: false, completedAt}` na mesma transação.

## Fase 2: API (~1 dia)

### Faixa de horário em `filter()`

- Parâmetros opcionais `hourFrom` e `hourTo` no formato `HH:MM`, sempre os dois juntos. Valem para todas as rotas que usam `filter()`, incluindo `/overview`.
- Minuto do dia em Brasília, fixo em UTC−3 (sem horário de verão desde 2019):
  ```sql
  ((time_ms/60000 - 180) % 1440 + 1440) % 1440
  ```
- O horário inicial entra e o final não: `>= início AND < fim`. Se o início for maior que o fim, a faixa cruza a meia-noite: `>= início OR < fim`.
- Formato inválido, só um dos dois informado ou início igual ao fim → `badRequest('Faixa de horário inválida.')`.

### `GET /api/insights`

Filtros: `range`, `from`, `to`, `client`, `hourFrom`, `hourTo`, `showHidden`.

```
{
  period, window: {from:'08:00', to:'11:30'} | null,
  sites:   { items:[{domain,queries}] (top 5), others, total, hidden:{queries,domains} },
  apps:    { items:[{id,name,queries}] (top 5), others, identifiedPct },
  devices: [{id,name,queries,blocked}] (top 10),
  heatmap: [{weekday:0-6, hour:0-23, queries}]
}
```

- **`sites`:** agrupa por `domain`. Sem `showHidden`, exclui `domain IN (lista oculta)` do top e do total e informa o que foi oculto em `hidden`.
- **`apps`:** agrupa por `hostname` no período e liga cada nome ao catálogo subindo os rótulos (`a.b.youtube.com` → `b.youtube.com` → `youtube.com`). As porcentagens são sobre as consultas identificadas. `identifiedPct` mostra quanto do total foi identificado.
- **`devices`:** nomes como em `clients()`: `clientDirectory[id] || client_name || id`.
- **`heatmap`:** ignora a faixa de horário, porque mostra o dia inteiro.

### `GET /api/latency`

Filtros: `range`, `from`, `to`, `client`.

```
{
  period, availableFrom,
  summary:  { avgMs, p95Ms, cachedPct, avgAllMs, upstreamQueries },
  series:   [{time, avgMs, queries}],
  upstreams:[{upstream, avgMs, queries}],
  slowDomains:[{domain, avgMs, queries}]
}
```

- "Sem cache" = `blocked=0 AND cached=0 AND upstream IS NOT NULL AND elapsed_ms IS NOT NULL`. Os valores `avgMs`, `p95Ms`, `series`, `upstreams` e `slowDomains` seguem essa regra.
- `avgAllMs` inclui as respostas do cache. É o número mais próximo do que a tela do resolvedor DNS mostra.
- `cachedPct` = respostas com `cached=1` sobre o total com `elapsed_ms` registrado.
- p95: `COUNT(*)`, depois `ORDER BY elapsed_ms LIMIT 1 OFFSET floor(n*0.95)`. Se ficar lento, guardar em cache por 60 s.
- `series`: buckets de 1 hora até 2 dias e de 1 dia acima disso, como em `overview()`.
- `slowDomains`: mínimo de 20 consultas sem cache, top 10 por média.
- `availableFrom`: `MIN(time_ms) WHERE elapsed_ms IS NOT NULL`. A tela mostra "Latência disponível desde …".

### Domínios ocultos

- `GET /api/hidden-domains` → `{items:[...]}`. Se `state.hiddenDomains` não existir, devolve a lista padrão.
- `PUT /api/hidden-domains` com `{items:[...]}`, protegida por `auth.requireAdmin`:
  - aceita até 200 domínios em minúsculas, válidos pelo `tldts`, sem repetição;
  - grava em `state.hiddenDomains`;
  - registra `hidden.update` no histórico de ações.
- Lista padrão inicial: `googleapis.com`, `gstatic.com`, `apple.com`, `icloud.com`, `microsoft.com`, `windowsupdate.com`, `msftconnecttest.com` e `akamaiedge.net`. Antes de publicar, ajustar com os 50 domínios mais consultados da instância real.

### Catálogo de apps

- **`server/resolver.mjs`, `blockedServices()`:** `GET blocked_services/all`. Valida que `blocked_services` é uma lista com `id`, `name` e `rules` (lista de textos).
- **`server/sync.mjs`:** atualiza o catálogo junto com `clientDirectory`, no máximo uma vez a cada 24 h. Grava em `state.serviceCatalog` o mapa `{dominio: {id,name}}` e a data `catalogAt`. Se falhar, mantém o anterior.
- Só entram regras do formato `^\|\|([a-z0-9.-]+)\^$`. Ficam de fora curingas (`||awsdns-*.com^`) e modificadores (`||amazonaws.com^$dnstype=~CNAME`); sem isso, toda a AWS seria contada como Netflix.
- `icon_svg` (opcional): exibir como `<img src="data:image/svg+xml;base64,…">`, que não executa script. A CSP padrão do helmet já permite `data:` em imagens.

### Rotas

`server/app.mjs` registra `/insights`, `/latency` e `/hidden-domains` depois de `auth.requireUser`, junto de `/overview`.

## Fase 3: telas (~2–3 dias)

- **`src/charts/`**, SVG feito à mão como `src/Chart.jsx`, sem biblioteca nova:
  - `Donut.jsx`: até 5 fatias + "Outros". Legenda com nome, porcentagem e consultas. `<title>`/`<desc>` com os valores.
  - `Heatmap.jsx`: grade de 7 × 24 com escala de uma cor. Clicar numa hora define a faixa de uma hora em "Das/Até".
  - `BarList.jsx`: barras horizontais com link para a página "Por usuário".
  - `src/Chart.jsx` passa a aceitar quais séries mostrar e a unidade (consultas ou ms), para servir também à latência.
  - Cores em variáveis de `src/styles.css`, com tema claro e escuro. Seguir a orientação da skill de visualização de dados.
- **`src/components.jsx`, `Filters`:** nova prop `showHours`, com dois `<input type="time">` ("Das" e "Até") e um botão para limpar.
- **`src/App.jsx`:**
  - nova página `performance: { title: 'Desempenho', icon: Gauge }`;
  - `hourFrom`/`hourTo` no estado e na URL do dashboard;
  - filtros da página de desempenho (período e dispositivo).
- **`src/pages/Dashboard.jsx`:** o `/overview` recebe a faixa de horário. Abaixo do top 10, a grade com as duas roscas, o mapa de calor (largura total) e as barras de dispositivos, vindos de `/insights`. Cada card tem estado de carregamento e de vazio.
- **Modal de domínios ocultos:** usa o `Modal` existente. Todos veem os domínios da lista; os campos de adicionar e remover só aparecem para o admin. "Mostrar tudo" funciona nos dois perfis. "Mostrar tudo" no card envia `showHidden=1`.
- **`src/pages/Performance.jsx`:**
  - 4 indicadores (classes `.metric` existentes);
  - gráfico de linha do tempo médio sem cache;
  - tabela por servidor DNS;
  - tabela de sites mais lentos;
  - aviso fixo: "É o tempo que o resolvedor DNS leva para resolver o nome do site. Não é o tempo de carregar a página nem a latência do link. Respostas do cache saem em menos de 1 ms."

## Testes e documentação

- **`tests/sync.test.mjs`:**
  - `elapsedMs` como número, texto, ausente e inválido;
  - `cached` e `upstream`;
  - o upsert preenche linhas antigas sem duplicar;
  - a recuperação de 7 dias roda uma vez e limpa a marca.
- **`tests/insights.test.mjs` (novo):**
  - 08:00 entra e 11:30 fica de fora;
  - faixa 22:00–02:00;
  - parâmetros inválidos → 400;
  - domínios ocultos fora do total e informados em `hidden`;
  - `showHidden`;
  - mapa de calor no horário de Brasília;
  - catálogo ignora regras com modificador ou curinga e liga subdomínios.
- **Latência:** média sem cache e bloqueadas, p95 com dados conhecidos, mínimo de 20 em `slowDomains`, `availableFrom`.
- **Domínios ocultos:** `GET` com a lista padrão, `PUT` validado, leitor recebe 403 no `PUT` mas lê a lista e usa `showHidden`, registro no histórico de ações com o autor. E2e com o leitor: dashboard completo e página "Desempenho" visíveis, sem os campos de edição no modal.
- **`tests/frontend.test.mjs` e e2e:** gráficos com dados, telas vazias, "Das/Até" na URL, menu "Desempenho". O resolvedor DNS falso dos testes passa a devolver `elapsedMs`, `cached`, `upstream` e `blocked_services/all`.
- **`docs/api.md`:** documentar `/insights`, `/latency`, `/hidden-domains` e os parâmetros `hourFrom`/`hourTo`.

## Riscos

- **A pizza conta consultas DNS, não visitas.** A lista de ocultos reduz o ruído, mas o texto do card precisa deixar isso claro.
- **Dispositivos:** os números só valem se o resolvedor DNS vir o IP real de cada aparelho (DNS no DHCP do AR280, ver `docs/resumo.md`).
- **Fuso fixo em UTC−3:** se o horário de verão voltar, a fórmula do minuto do dia precisa usar o fuso real.
- **O número de latência não mede o trajeto do aparelho até o resolvedor DNS.** A "latência para sites" pedida no resumo continua dependendo do medidor dentro da rede do cliente.

## Ordem e esforço

| Fase | Esforço |
|---|---|
| 1. Guardar a latência + publicar | ~1 dia |
| 2. API | ~1 dia |
| 3. Telas | ~2–3 dias |
| Testes e documentação | incluídos nas fases |
| **Total** | **5 a 6 dias** |
