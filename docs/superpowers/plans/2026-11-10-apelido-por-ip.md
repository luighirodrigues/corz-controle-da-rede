# Apelido (nome) por IP dos dispositivos

## Contexto

Hoje o nome de cada dispositivo vem do resolvedor DNS (`clientDirectory`, gravado pelo `server/sync.mjs` a partir de `clients`/`auto_clients`) ou do `client_name` da consulta. Quando o resolvedor não conhece o aparelho, o painel mostra só o IP. O usuário quer dar um nome (apelido) a cada IP.

**Decisões (10/11/2026):**
- O apelido fica **só no painel** (banco local). Nada é gravado no resolvedor DNS.
- A edição é feita **só em "Por usuário"**, com um lápis ao lado do usuário escolhido no seletor.
- **Perfis:** só o admin edita (muda a visão de todos). O leitor vê os nomes. Segue a memória "perfis-de-acesso".
- **Prioridade do nome:** apelido > nome do resolvedor (`clientDirectory`) > `client_name` da consulta > IP.

## Backend

### `server/db.mjs`
- **Armazenamento:** chave `clientAliases` na tabela `state` (`{ "<client id>": "Nome" }`), igual a `hiddenDomains`. Não precisa de migração.
- **Helper único de nome:** `names()` lê `clientAliases` e `clientDirectory` uma vez por chamada e devolve `(id, queryName) => aliases[id] || directory[id] || queryName || id`. Ele substitui as três cópias de `directory[id]||row.name||id`:
  - `clients()` (linha 104);
  - `siteClients()` (linha 83);
  - `devices` em `server/insights.mjs:72-73`, recebendo `names` por `createInsights({sql,filter,getState,names})`.
- **`clients()`** passa a devolver `{ id, name, alias, originalName, queries, lastSeen }`:
  - `alias` é o apelido ou `null`;
  - `originalName` é o nome do resolvedor ou da consulta, ou `null`;
  - os IPs que só têm apelido também entram, como os que só estão no `clientDirectory`.
- **`setClientAlias(client, name)`:** valida e faz ler, alterar e gravar dentro de `tx()`. Um nome vazio ou `null` remove o apelido. Devolve `{ client, alias }`.
- **Validação** (`badRequest`, mensagens em português):
  - `client`: string de 1 a 256 caracteres. Precisa existir em `queries` (usa o índice `queries_client`), no `clientDirectory` ou já ter apelido. Senão, "Dispositivo não encontrado.";
  - `name`: string. O texto é aparado e os espaços repetidos viram um só. Até 64 caracteres. Caracteres de controle e de formatação (`\p{Cc}`, `\p{Cf}`, inclusive a inversão bidi) são recusados;
  - limite de 2000 apelidos.

### `server/app.mjs`
- `api.put("/client-alias", auth.requireAdmin, ...)`, com o corpo `{ client, name }`. Chama `db.setClientAlias` e registra `audit(req, "client.alias")`, sem `target`, porque a coluna é o id de um usuário do painel. Responde `{ client, alias }`.
- Origin, CSRF e JSON já são exigidos pelos middlewares existentes.
- Nenhuma rota de leitura nova: `/clients`, `/insights`, `/site-clients` já trazem o nome resolvido.

## Frontend

### `src/DevicePicker.jsx`
- Nova prop opcional `onRename`. Quando ela existe e há um usuário escolhido, aparece um botão `icon-button` com `Pencil` (lucide) na `.device-picker-row`, entre o seletor e o "Limpar usuário". O rótulo acessível é "Dar nome a <nome>", e o title "Dar nome".
- A busca também procura em `originalName`, para achar "ana-pc" mesmo quando o apelido é "Ana".

### `src/AliasDialog.jsx` (novo)
- Usa o `Modal` de `src/components.jsx` e segue o padrão de `src/pages/HiddenDomains.jsx`: estados `busy` e `error`, `ErrorBox`, botões Cancelar e Salvar com `LoaderCircle`.
- Campo "Nome" com `maxLength={64}`, preenchido com o apelido atual e com foco ao abrir. Mostra o IP e, quando existe, "Nome no resolvedor: <originalName>".
- Texto de ajuda:
  - "Fica só no painel e vale para todos os usuários.";
  - "O nome fica ligado ao IP. Se o roteador trocar o IP do aparelho, use reserva de IP no DHCP.".
- Quando já há apelido, aparece o botão "Remover nome", que envia `name: ''`.
- Ao salvar: `api('/client-alias', { method: 'PUT', body: { client, name } })`, depois `onSaved(result)`.

### `src/pages/Clients.jsx` e `src/App.jsx`
- `Clients` recebe `admin` (já vem em `pageProps`), `onChanged` e `notify`. O `App.jsx` passa `onChanged={changed} notify={setToast}` ao render de `Clients`, linha 193.
- Novo estado `renaming`. `DevicePicker` recebe `onRename={admin ? () => setRenaming(selected) : undefined}`.
- Depois de salvar: fecha o diálogo, chama `onChanged()` (a revisão recarrega `/clients`, os gráficos e as tabelas) e mostra o toast "Nome salvo." ou "Nome removido.".
- **Telas que mostram o apelido sem mudar nada:** seletor, "Ativos recentemente", "Dispositivos que mais consultam" no dashboard, "Por site", e o filtro "Dispositivo" de Ranking e Desempenho. Todas usam `name` vindo do servidor.

## Testes

- **`tests/client-alias.test.mjs` (novo, nos moldes de `tests/insights.test.mjs`):**
  - o apelido vence `clientDirectory` e `client_name` em `clients()`, `siteClients()` e `insights().devices`. Ao remover, volta o nome anterior;
  - `originalName` e `alias` aparecem em `clients()`;
  - validação: aparar e juntar espaços; recusar mais de 64 caracteres, caracteres de controle e bidi, valor que não é string, dispositivo desconhecido e passar do limite;
  - HTTP: sem sessão dá 401. O admin grava (200) e o `security_audit` registra `client.alias`. O leitor recebe 403 no PUT e continua vendo o nome em `/clients`.
- **`tests/client-activity.test.mjs:138`:** o `deepEqual` passa a incluir `alias: null, originalName: 'TV'`.
- **`e2e/clients.spec.js`:**
  - com o mock de leitor, o lápis não aparece;
  - novo caso com sessão de admin: abrir o lápis, salvar, conferir o corpo do `PUT /api/client-alias` e o novo nome no seletor depois que `/api/clients` devolve o apelido.
- Registrar o plano em `docs/superpowers/plans/2026-11-10-apelido-por-ip.md`, como nas outras features.

## Verificação

1. `npm test`: todos os testes `node --test`, inclusive os novos.
2. `npx playwright test e2e/clients.spec.js`.
3. Manual com `npm run dev`:
   - entrar como admin, abrir "Por usuário", escolher um IP sem nome, clicar no lápis, salvar "Ana";
   - conferir o nome no seletor, no dashboard ("Dispositivos que mais consultam") e em "Por site";
   - "Remover nome" deve trazer de volta o nome do resolvedor ou o IP;
   - entrar como leitor: o lápis não aparece e o nome continua visível.
