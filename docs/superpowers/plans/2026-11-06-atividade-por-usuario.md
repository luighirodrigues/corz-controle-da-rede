# Atividade por usuário no estilo do dashboard

O usuário pediu que a aba "Por usuário", a que lista os domínios acessados por cada usuário, use os gráficos do dashboard para mostrar o que a pessoa anda fazendo e em quais horários. Pediu também um seletor de usuário mais bonito e uma linha do tempo compacta, escolhendo um dia de cada vez.

## Decisões aprovadas (06/11/2026)

- **Aba:** "Por usuário" (`#clients`). A aba "Usuários" (contas do painel) não muda.
- **Seletor de usuário novo**, no lugar do `<select>` atual.
- **Sessão:** intervalos de 5 minutos com consulta. Uma pausa de até 10 minutos continua sendo a mesma sessão.
- **Linha do tempo compacta**, um dia por vez, escolhido numa faixa de dias.
- **Domínios ocultos:** ficam fora do tempo ativo e da linha do tempo por padrão, com a mesma lista e o mesmo "Mostrar tudo" do dashboard.
- **Bloco da linha do tempo:** passar o mouse ou focar mostra o horário e os 3 sites daquele trecho. O clique não muda os filtros.
- **"Ativo agora":** último acesso há menos de 15 minutos, contado a partir da última coleta do resolvedor DNS.
- **LGPD:** já existe política escrita. A tela só mantém os avisos "estimado" e "consultas DNS, não visitas".
- **Perfis:** o leitor vê tudo (rotas novas com `auth.requireUser`). Nada novo grava dados.

## Situação atual (conferida em 06/11/2026)

- **`src/pages/Clients.jsx`:** um `<select>` nativo "Usuário / dispositivo" dentro de `Filters`. Ao escolher, mostra os 4 indicadores de `Overview`, a tabela de domínios e o gráfico "Atividade", recolhido num `<details>`. Não tem roscas, mapa de calor, filtro "Das/Até" nem horários.
- **O backend já filtra os gráficos por dispositivo.** `insights()` (`server/insights.mjs`) usa `filter()` (`server/db.mjs`), que já trata `client`. `GET /api/insights?client=10.0.0.1` devolve as roscas e o mapa de calor só daquele dispositivo. `/overview` e `/domains` já aceitam `hourFrom`/`hourTo`.
- **Prontos para reusar:** `Donut`, `Heatmap`, `BarList` (`src/charts/`), `Chart` e o `Card` interno de `Dashboard.jsx`. Também as classes `.site-cards`/`.site-card` e `.user-avatar`.
- **`db.clients()`** devolve `{id, name, queries}`, sem a data do último acesso.
- **O dashboard já leva até aqui:** cada barra de "Dispositivos que mais consultam" abre `#clients?client=<id>`.
- **Índice:** `queries_client (client, time_ms)` atende as consultas por dispositivo.
- **Falta no backend:** horário da primeira e da última atividade, tempo ativo e as sessões de cada dia.
- **Sem bibliotecas novas:** o projeto usa só React, lucide-react e SVG feito à mão. O seletor e a linha do tempo seguem o mesmo caminho.

## Fluxo

```
Por usuário (#clients?client=10.0.0.20&range=7d&day=2026-11-05)

┌ [AN] Ana · 10.0.0.20   ● Ativo agora                       ▾ ┐   ← seletor novo
└──────────────────────────────────────────────────────────────┘
  ┌──────────────────────────────────────────────┐
  │ 🔍 Buscar por nome ou IP                     │
  │ [AN] Ana          10.0.0.20   ● Ativo agora  │
  │ [BR] Bruno        10.0.0.31   Visto há 2 h   │
  │ [TV] TV da sala   10.0.0.45   Visto 03/11    │
  └──────────────────────────────────────────────┘

Período: [Últimos 7 dias]   Das [  :  ]  Até [  :  ]

[Consultas 8.420] [Bloqueadas 210] [Tempo ativo ~31h] [Dias com uso 5 de 7]

┌ Dias ──────────────────────────────────────────────────────────────────┐
│ ┌ qui 30/10 ┐┌ sex 31/10 ┐┌ sáb 01/11 ┐ ... ┌ qua 05/11 ┐                │
│ │ 08:05–18:10││ 08:20–17:55││  sem uso  │     │ 08:12–18:40│ ← selecionado │
│ │ ▇▇▇▇▇ 6h05 ││ ▇▇▇▇ 5h40  ││           │     │ ▇▇▇▇▇ 6h20 │               │
│ └───────────┘└───────────┘└───────────┘     └───────────┘                │
├ Linha do tempo de qua, 05/11 ──────────────────────────────────────────┤
│ Geral        ▕    ███ ███████   ████████ ██        ▏                     │
│ youtube.com  ▕         ██          ███             ▏                     │
│ whatsapp.net ▕    ▪ ▪   ▪  ▪   ▪   ▪  ▪   ▪        ▏                     │
│ instagram    ▕                    █████            ▏                     │
│              00   03   06   09   12   15   18   21  24                   │
└────────────────────────────────────────────────────────────────────────┘

┌ Sites (top 5) ─────┐ ┌ Aplicativos ─────────┐   ← mesmos cards do dashboard
┌ Uso por dia da semana e hora ── clique numa hora → Das/Até ┐
┌ Tempo estimado por site ── youtube.com ████████ 4h10 ┐
Domínios (tabela atual, com bloquear)
▸ Atividade (gráfico atual)

Sem usuário escolhido:
┌ Ativos recentemente ─────────────────────────────────────────┐
│ [AN] Ana     [BR] Bruno     [TV] TV da sala   ...  (até 10)   │
│ 10.0.0.20    10.0.0.31      10.0.0.45                         │
│ ● Ativo agora Visto há 2 h  Visto 03/11                       │
└───────────────────────────────────────────────────────────────┘
```

## Fase 1: seletor de usuário (~1 dia)

### Backend

- **`db.clients()`** passa a devolver `lastSeen` (`MAX(time_ms)` em ISO, ou `null` para quem só está no `clientDirectory`). Entra na mesma consulta agrupada que já existe, sem custo extra.

### `src/DevicePicker.jsx` (novo)

- **Botão:** iniciais do nome em `.user-avatar`, nome em destaque, IP em cinza (só quando o nome for diferente do IP), situação e uma seta. Sem ninguém escolhido: "Escolha um usuário".
- **Lista aberta:**
  - campo "Buscar por nome ou IP", que ignora acentos e maiúsculas;
  - cada linha com iniciais, nome, IP e situação;
  - ordem: ativos nos últimos 15 minutos, depois do acesso mais recente para o mais antigo, e por último os aparelhos sem consultas.
- **Situação:**
  - ponto verde "Ativo agora" quando o último acesso foi há menos de 15 minutos;
  - "Visto há 2 h" até 24 horas;
  - "Visto 03/11" acima disso;
  - "Sem consultas registradas" quando `lastSeen` é `null`.
- **Acessibilidade:** padrão combobox do WAI-ARIA:
  - campo com `role="combobox"`, `aria-expanded`, `aria-controls` e `aria-activedescendant`;
  - lista com `role="listbox"` e itens `role="option"` com `aria-selected`;
  - teclas ↑ ↓ Home End Enter Esc. Esc e clique fora fecham e devolvem o foco ao botão;
  - rótulo acessível "Usuário".
- **Celular (≤ 640 px):** a lista ocupa a largura toda, com altura máxima de 60% da tela e rolagem própria. Sem rolagem horizontal da página.
- Usa só lucide-react e CSS. As cores vêm dos tokens de `src/styles.css`, com tema claro e escuro.

### `src/pages/Clients.jsx`

- O seletor fica no topo, no lugar de `.client-selection`. `Filters` recebe `showClient={false}`.
- **Sem usuário escolhido:** em vez do aviso "Selecione um dispositivo", um card "Ativos recentemente" com até 10 usuários no estilo de `.site-cards` (iniciais, nome, IP e situação). O clique escolhe o usuário. Sem nenhum dispositivo, continua o aviso atual.
- **Desempenho:** o filtro "Dispositivo" pode usar o mesmo componente depois, com a opção "Todos os dispositivos". Fica fora deste plano.

## Fase 2: gráficos do dashboard no "Por usuário" (~1 dia, só frontend)

- **Extrair `Card`** de `Dashboard.jsx` para `src/components.jsx`, para as duas páginas usarem o mesmo.
- **Com um usuário escolhido**, chamar `/insights?client=<id>` com o período, "Das/Até" e `showHidden` e mostrar:
  - os cards "Sites" e "Aplicativos" (roscas), com o aviso de consultas de sistema ocultas e "Mostrar tudo";
  - o card largo "Uso por dia da semana e hora". O clique numa hora preenche "Das/Até".
- **Um só "Mostrar tudo":** o botão do card "Sites" controla um estado `showHidden` único da página. Esse estado vai também para `/client-activity` e `/client-day`, para o tempo ativo, a faixa de dias e a linha do tempo seguirem o card. O botão "Domínios ocultos", que edita a lista, fica só no dashboard.
- **`Filters` com `showHours`** nesta página. A faixa de horário vale para indicadores, roscas, tempo por site e tabela de domínios. O mapa de calor e a linha do tempo mostram o dia inteiro e só destacam a faixa.
- **`src/App.jsx`:**
  - `filtersFromHash` e `pageHash` passam a ler e gravar em `clients` os parâmetros `client`, `hourFrom`, `hourTo` e `day`;
  - criar `changeClientFilters` com `history.replaceState`, como em `changeDashboardFilters`. Hoje `setClientFilters` não atualiza a URL, então o link perde o usuário escolhido.
- A tabela de domínios e o gráfico "Atividade" continuam abaixo, como hoje.

## Fase 3: horários na API (~1,5 dia)

### Regra de tempo ativo e sessão

- **Tempo ativo:** o dia é dividido em intervalos de 5 minutos (`time_ms/300000`). Cada intervalo com pelo menos uma consulta conta 5 minutos.
- **Sessão:** intervalos seguidos viram um bloco. Uma pausa de até 10 minutos (até 2 intervalos vazios) continua no mesmo bloco; 15 minutos ou mais abrem outro.
- **Domínios ocultos** (a lista do dashboard) ficam fora do tempo ativo. Sem isso, Windows Update e iCloud contariam como uso. Com `showHidden=1`, eles entram.
- **Dias** em horário de Brasília (UTC−3 fixo, como o mapa de calor).
- **Uma consulta base** para as duas rotas:
  ```sql
  SELECT domain, time_ms/300000 bucket, COUNT(*) queries, SUM(blocked) blocked
  FROM queries WHERE <filter com client> AND domain IS NOT NULL
  GROUP BY domain, bucket
  ```
  Agrupar por dia, por site e por sessão é feito em JS, num helper usado pelas duas rotas.

### `GET /api/client-activity`: resumo do período e faixa de dias

Filtros: `client` (obrigatório), `range`, `from`, `to`, `hourFrom`, `hourTo`, `showHidden`.

```
{
  period, window,
  summary: { queries, blocked, activeMinutes, activeDays, totalDays, firstSeen, lastSeen },
  days:  [{ date:'2026-11-05', first:'08:12', last:'18:40', activeMinutes, queries }],  // todos os dias do período, inclusive sem uso
  sites: [{ domain, activeMinutes, queries, blocked }]                                    // top 8 por tempo ativo
}
```

- Um dia sem uso vem com `first: null`, `last: null`, `activeMinutes: 0`. Mostrar os dias vazios deixa visível a ausência.
- Com "Das/Até", `first`, `last` e o tempo de cada dia ficam dentro da faixa.

### `GET /api/client-day`: linha do tempo de um dia

Filtros: `client` (obrigatório), `date` (`AAAA-MM-DD`), `showHidden`. Usa `filter({range:'custom', from:date, to:date, client})`, que já valida a data e calcula 00:00–24:00 de Brasília.

```
{
  date, from, to,
  summary: { first, last, activeMinutes, queries, blocked },
  general: [{ start, end, queries, top:['youtube.com','googlevideo.com','instagram.com'] }],
  sites:   [{ domain, activeMinutes, queries, sessions:[{ start, end, queries }] }],   // top 5 por tempo ativo
  others:  { domains, activeMinutes }
}
```

- `general.top`: os 3 domínios com mais consultas dentro de cada bloco. Aparecem na dica do bloco e respondem "o que estava fazendo" sem outra chamada.
- Esta rota ignora "Das/Até" de propósito: a linha do tempo mostra o dia inteiro.

### Comum às duas rotas

- **Erros:**
  - `client` ausente ou com mais de 256 caracteres → `badRequest('Cliente inválido.')`;
  - `date` inválida → o erro atual de `period()`;
  - usuário sem consultas → listas vazias e `first`/`firstSeen` em `null`.
- **Implementação:** `clientActivity()` e `clientDay()` em `server/insights.mjs`, exportadas por `createInsights` e registradas em `server/app.mjs` junto de `/insights`.
- **Desempenho:** medir com a base sintética do plano de latência (1,1 milhão de linhas) e um usuário pesado em 30 dias. Meta: menos de 300 ms em `client-activity` e menos de 50 ms em `client-day`. Se a primeira passar, agregar por dia direto no SQL acima de 7 dias.

## Fase 4: faixa de dias e linha do tempo compacta (~1,5 dia)

### Faixa de dias

Fica em `src/pages/Clients.jsx` ou num componente próprio.

- Um botão por dia do período, em ordem do mais antigo para o mais recente. Cada botão mostra:
  - dia da semana e data (`qua 05/11`);
  - primeira e última atividade (`08:12–18:40`) ou "sem uso";
  - uma barrinha de tempo ativo (proporcional a 12 h) e o total (`6h20`).
- **Seleção padrão:** o dia mais recente com uso. Escolher outro grava `day` na URL.
- **Visual:** rolagem horizontal com `scroll-snap`, que leva ao dia escolhido. No celular, cerca de 3 dias visíveis.
- **Acessibilidade:** grupo de botões com `aria-pressed`. O rótulo diz tudo: "quarta-feira, 05/11: das 08:12 às 18:40, 6 horas e 20 minutos ativo".
- Com 24 horas no período aparecem 2 dias (ontem e hoje), porque as 24 horas cruzam a meia-noite.

### `src/charts/Timeline.jsx` (novo)

SVG feito à mão, como os outros gráficos.

- **Linhas:**
  - "Geral" com 14 px;
  - até 5 sites com 10 px cada;
  - uma linha "+N sites" com o tempo dos outros, sem blocos.
- **Medidas:** cerca de 120 px de altura, coluna de nomes com 110 px, eixo das 00 às 24 com marcas a cada 3 horas.
- **Faixa "Das/Até"** sombreada, como o destaque do mapa de calor.
- **Dica por bloco** (`<title>` e foco por teclado): "14:05–14:50 · 120 consultas · youtube.com, googlevideo.com, instagram.com". O `<desc>` resume o dia. O clique não muda filtros.
- **Cores:** "Geral" em `--viz-1`; os sites num tom neutro só, para não repetir com outro sentido as cores das roscas.
- **Estados:** carregando; dia sem uso ("Sem consultas neste dia").

### Outros elementos

- **Indicadores:** Consultas, Bloqueadas, "Tempo ativo (estimado)" e "Dias com uso" (`5 de 7`).
- **"Tempo estimado por site":** `BarList` com uma nova prop `format`, para mostrar `4h10` em vez de número.
- **Nota fixa:** "O tempo ativo conta intervalos de 5 minutos com consultas; pausas de até 10 minutos contam como a mesma sessão. Aplicativos em segundo plano também consultam."

## Testes

- **`tests/insights.test.mjs`:**
  - `/insights` com `client` conta só aquele usuário (roscas e mapa de calor);
  - **sessão:**
    - pausa de 10 minutos mantém o bloco e de 15 minutos abre outro;
    - `activeMinutes` = intervalos × 5;
  - **domínios ocultos:** ficam fora do tempo ativo, e `showHidden` traz de volta;
  - **dias e horários:**
    - consultas às 23:50 e às 00:10 de Brasília caem em dias diferentes;
    - `days` inclui dias sem uso com `first: null`;
    - "Das/Até" limita `first`, `last` e o tempo em `client-activity`;
    - `client-day` ignora "Das/Até";
  - **conteúdo:** `general.top` traz os 3 domínios do bloco;
  - **erros:** `client` ausente ou longo → 400; `date` inválida → 400.
- **`tests/server.test.mjs`** (ou equivalente): `/clients` traz `lastSeen`; as rotas novas pedem login e funcionam para o leitor.
- **`e2e/clients.spec.js`.** O teste atual usa `getByLabel('Usuário / dispositivo').selectOption(...)` e passa a usar o seletor novo. Conferir:
  - `getByRole('combobox', { name: 'Usuário' })`, digitar "Ana" e escolher a opção;
  - teclado: ↓ e Enter escolhem, Esc fecha e devolve o foco;
  - sem usuário: aparecem os cards "Ativos recentemente", e o clique escolhe;
  - com usuário: aparecem as roscas, o mapa de calor, a faixa de dias e a linha do tempo;
  - trocar o dia muda `day` na URL e recarrega a linha do tempo;
  - o clique no mapa de calor preenche "Das/Até";
  - o link do dashboard (`#clients?client=…`) abre o usuário certo;
  - sem rolagem horizontal da página em 375 px, inclusive com a lista aberta.
- **`docs/api.md`:** documentar `GET /api/client-activity`, `GET /api/client-day` e o campo `lastSeen` de `/clients`.

## Limites

- Uma pessoa com dois aparelhos aparece como dois usuários. Juntar exige o perfil por pessoa de `clients/add` no resolvedor DNS (fora deste plano).
- IP dinâmico mistura pessoas. Depende da reserva de IP no DHCP do AR280.
- O cache de DNS esconde parte do uso, então o tempo ativo tende a ficar abaixo do real.
- "Ativo agora" e a linha do tempo só enxergam até a última coleta do resolvedor DNS.
