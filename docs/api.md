# Contrato do painel

JSON, mesma origem, prefixo `/api`. Mutações exigem Origin exata e JSON; autenticadas exigem `X-CSRF-Token` da sessão. Erros `{error}`; credenciais/desafios inválidos incluem `code: AUTH_CREDENTIALS_INVALID` (401), distinto de sessão ausente/expirada. API usa Cache-Control:no-store. Segredos nunca devem ir para URL/localStorage/logs.

## Identidade e MFA opcional

- `GET /session` → `{user,csrfToken,setupRequired}`; user `{id,name,username,role,mfaEnabled}` ou null. O booleano público nunca expõe segredo.
- `POST /setup` `{token,name,username,password}` → sessão sem MFA; somente desenvolvimento/teste, 404 em produção.
- `POST /login` `{username,password}` → sessão quando MFA desativado; `{challengeToken,mfaRequired:true}` sem sessão quando ativado. Pending/disabled e MFA enabled sem seed falham.
- `POST /auth/verify` `{challengeToken,code}` → sessão com novo CSRF/cookie após TOTP válido. Replay recusado atomicamente.
- `POST /auth/activate` `{token,password}` → sessão sem MFA para convite novo. Recuperação operacional permanece pending até novo convite; preserva MFA (matrícula obrigatória se anteriormente enabled). Token invite de uso único, 30min.
- `POST /auth/enroll` `{challengeToken,code}` → sessão + dez `recoveryCodes`, exclusivamente recuperação/troca de MFA pending. Desafio 5min, cinco erros; limites persistentes por conta.
- `POST /auth/mfa/enable` `{password}` → `{challengeToken,secret,uri,mfaRequired:true}`; titular autenticado sem MFA confirma senha atual explícita. Novo início invalida o anterior. Finalidade mfa-enable vinculada à conta/versão, 5min; não altera login atual.
- `POST /auth/mfa/confirm` `{challengeToken,code}` → sessão nova + dez `recoveryCodes`; titular autenticado, finalidade mfa-enable. TOTP válido ativa MFA, incrementa auth_version e revoga sessões/desafios anteriores.
- `POST /auth/mfa/cancel` `{}` → `{ok:true}`; titular invalida matrícula opcional sem alterar proteção.
- `POST /auth/mfa/disable` `{password,code}` → `{ok:true}`; titular confirma senha atual + TOTP novo mesmo com reauth recente. Limpa seed/replay/códigos/desafios, incrementa versão e encerra todas as sessões. Próximo login usa senha.
- `POST /auth/recover` `{username,password,code}` → matrícula limitada de novo fator, somente MFA enabled. Consome código, invalida fator/sessões/códigos imediatamente. Não autentica antes de novo fator confirmado.
- `POST /auth/reset` `{token,password}` → `{ok:true}`; só muda senha, revoga sessões/desafios, preserva MFA e nunca autentica.
- `POST /logout` `{}` → `{ok:true}`, encerra sessão atual.
- `POST /auth/reauth` `{password,code?}` → `{ok:true}`; cinco minutos. Com MFA exige também TOTP ainda não utilizado; sem MFA exige senha.
- `POST /auth/activity` `{}` → `{ok:true}`, renova idle por interação, limitado. GET não renova.
- `POST /auth/logout-all` `{}` → `{ok:true}`; exige reauth recente, revoga sessões/desafios e incrementa versão.
- `POST /auth/change-password` `{password}` → `{ok:true}`, exige reauth e revoga sessões.
- `POST /auth/change-mfa` `{}` → matrícula limitada para conta MFA enabled; exige reauth, revoga fator/sessões e deixa pending.
- `POST /auth/recovery-codes` `{}` → `{recoveryCodes}`; exige MFA enabled e reauth, substitui conjunto.
- `GET /auth/sessions` → `{items:[{user_id,created_at,activity_at,expires_at}]}`; admin, sem tokens.
- `GET /security-audit` → últimas 100 operações de segurança, admin.

Sessão absoluta oito horas, idle trinta minutos. Produção usa `__Host-corz_session;Secure;HttpOnly;SameSite=Strict;Path=/`, sem Domain. Convites/códigos/tokens são bearer de alta entropia com hashes armazenados. Seed cifrado com chave externa vinculado à conta. Migração v2 preserva proteção de contas legadas; pending nunca é liberado pela ausência de seed.

## Rede

Admin e leitor ativo consultam toda a rede, sem isolamento por dispositivo:

- `GET /status` → `{resolver:{connected,version,protectionEnabled,error},sync:{running,lastSuccess,lastError,importedCount,oldestQuery,latestQuery,complete,gaps},retentionDays}`.
- `GET /clients` → `{items:[{id,name,alias,originalName,queries,lastSeen}]}`; id IP/client ID. `name`: apelido do painel, depois o diretório de clientes do resolvedor DNS, depois o nome do log, depois o id. `alias`: apelido gravado no painel ou `null`. `originalName`: nome do diretório ou do log, ou `null`. `lastSeen`: ISO da última consulta, `null` para quem só existe no diretório ou só tem apelido.
- `PUT /client-alias` `{client,name}` → `{client,alias}`, admin. Grava o apelido do dispositivo só no painel (estado `clientAliases`); nada vai para o resolvedor DNS. `name` é aparado e espaços repetidos viram um; `''` ou `null` removem. Até 64 caracteres, sem caracteres de controle ou de formatação (bidi, largura zero); até 2000 apelidos. `client` precisa existir nas consultas, no diretório ou já ter apelido (400 `Dispositivo não encontrado.`). Registra `client.alias` em `/security-audit`. Leitor recebe 403. O apelido vale para `/clients`, `/site-clients` e `devices` de `/insights`.
- `GET /overview` → `{totals:{queries,blocked,domains,clients},series:[{time,queries,blocked}],topDomains:[{domain,queries,blocked,lastSeen}],topBlocked:[{domain,queries,blocked,lastSeen}],period:{from,to}}`.
- `GET /domains` → `{items:[{domain,queries,blocked,lastSeen,isBlocked}],total,page,pageSize}`.
- `GET /site-clients` → `{domain,items:[{id,name,queries,blocked,lastSeen}],totals:{queries,blocked,clients},isBlocked,period:{from,to}}`; dispositivos que consultaram o site, por consultas decrescentes (até 500). `domain` obrigatório, minúsculo, 1–253 caracteres (400 `Site inválido.`); `range`, `from`, `to` como abaixo; ignora `client`. `name` como em `/clients`.
- Filtros overview/domains/site-clients: `range=24h|7d|30d|custom`, `from=YYYY-MM-DD`, `to=YYYY-MM-DD` inclusivas São Paulo, `client`; domains também search/page/pageSize (20 padrão, 100 máximo). Datas ISO UTC.
- Faixa de horário (rotas com filtros: `/overview`, `/domains`, `/site-clients`, `/insights`, `/latency`): `hourFrom` e `hourTo` em `HH:MM`, sempre juntos, horário de Brasília (UTC−3 fixo). O início entra e o fim não (`>= início AND < fim`); início maior que o fim cruza a meia-noite. Formato inválido, só um dos dois ou início igual ao fim → 400 `Faixa de horário inválida.` Valores vazios equivalem a ausentes.
- `GET /insights` → `{period,window:{from,to}|null,sites:{items:[{domain,queries}],others,total,hidden:{queries,domains,applied}},apps:{items:[{id,name,queries,icon}],others,identified,identifiedPct},devices:[{id,name,queries,blocked}],heatmap:[{weekday,hour,queries}]}`; leitor e admin. Filtros: `range`, `from`, `to`, `client`, `hourFrom`, `hourTo`, `showHidden=1`. `sites` e `apps` trazem o top 5 e o restante em `others`; contam consultas DNS, não visitas. Sem `showHidden`, domínios da lista oculta (e seus subdomínios) saem de `sites`, `apps` e do total; `hidden` informa quanto saiu (`applied:false` quando `showHidden`). `apps` liga cada hostname ao catálogo de serviços do resolvedor DNS subindo os rótulos; `icon` é um `data:image/svg+xml;base64` ou null; `identifiedPct` é a parcela do total identificada. `devices`: top 10, nome como em `/clients`. `heatmap`: só células com consultas, `weekday` 0=domingo…6=sábado e `hour` 0–23 em Brasília; ignora `hourFrom`/`hourTo`.
- `GET /client-activity` → `{period,window,summary:{queries,blocked,activeMinutes,activeDays,totalDays,firstSeen,lastSeen},days:[{date,first,last,activeMinutes,queries}],sites:[{domain,activeMinutes,queries,blocked}]}`; leitor e admin. Filtros: `client` (obrigatório, até 256 caracteres; ausente ou longo → 400 `Cliente inválido.`), `range`, `from`, `to`, `hourFrom`, `hourTo`, `showHidden=1`. **Tempo ativo:** o dia é dividido em intervalos de 5 minutos (`time_ms/300000`) e cada intervalo com ao menos uma consulta conta 5 minutos. Domínios da lista oculta ficam fora de tudo (consultas, bloqueadas, tempo ativo, dias e sites) a menos que `showHidden=1`. `days`: um item por dia de Brasília que o período toca, inclusive dias sem uso (`first:null`, `last:null`, `activeMinutes:0`); `first`/`last` são `HH:MM` da primeira e da última consulta do dia e, com `hourFrom`/`hourTo`, ficam dentro da faixa. Num período móvel o primeiro dia é parcial (24h → 2 dias, 7d → 8 dias). `summary.activeDays` conta os dias com uso e `totalDays` os dias de `days`. `sites`: top 8 por tempo ativo. Usuário sem consultas → listas vazias e `firstSeen`/`lastSeen` nulos.
- `GET /client-day` → `{date,from,to,summary:{first,last,activeMinutes,queries,blocked},general:[{start,end,queries,top:[domain]}],sites:[{domain,activeMinutes,queries,sessions:[{start,end,queries}]}],others:{domains,activeMinutes}}`; leitor e admin. Filtros: `client` (obrigatório), `date` (`AAAA-MM-DD`, inválida → 400 `Informe datas válidas.`), `showHidden=1`. Linha do tempo de um dia: ignora `hourFrom`/`hourTo` de propósito. **Sessão:** intervalos de 5 minutos seguidos formam um bloco; uma pausa de até 10 minutos (até 2 intervalos vazios) continua no mesmo bloco, 15 minutos ou mais abrem outro. `general`: blocos de todas as consultas, com os 3 domínios mais consultados em `top`. `sites`: top 5 por tempo ativo, cada um com suas próprias sessões; `others` resume os demais (`activeMinutes` = intervalos em que algum deles teve consulta). Horários em Brasília.
- `GET /latency` → `{period,availableFrom,summary:{avgMs,p95Ms,cachedPct,avgAllMs,upstreamQueries},series:[{time,avgMs,queries}],upstreams:[{upstream,avgMs,queries}],slowDomains:[{domain,avgMs,queries}]}`; leitor e admin. Filtros: `range`, `from`, `to`, `client`. Valores em ms. `avgMs`, `p95Ms`, `series`, `upstreams` e `slowDomains` consideram só respostas sem cache e não bloqueadas que foram a um servidor DNS; `avgAllMs` inclui cache e bloqueios (próximo da tela do resolvedor DNS); `cachedPct` é sobre as consultas com tempo registrado. `series`: buckets de 1 hora até 2 dias e de 1 dia acima, `avgMs` null em buckets sem dados. `slowDomains` exige 20 consultas, top 10. `availableFrom`: primeira consulta com tempo registrado (null se nenhuma). Mede o tempo do resolvedor DNS para resolver o nome, não a latência do link.
- `GET /hidden-domains` → `{items:[domain]}`; leitor e admin. Sem lista gravada devolve a padrão (googleapis.com, gstatic.com, apple.com, icloud.com, microsoft.com, windowsupdate.com, msftconnecttest.com, akamaiedge.net).
- `PUT /hidden-domains` `{items:[domain]}` → `{items}`, admin. Até 200 domínios, minúsculos, válidos (sufixos ICANN puros como `co.uk` e IPs são recusados), sem repetição; 400 caso contrário. Registra `hidden.update` em `/security-audit`. Leitor recebe 403.
- `POST /sync` `{}` → `{ok:true}`, admin.
- `GET /blocks` → `{items:[{domain,rule,managed,createdAt,createdBy}],otherRulesCount,stale,error}`. Origem externa autor/data null; indisponibilidade pode usar cache stale.
- `POST /blocks` `{domain}` → `{message,confirmed,domain,stillBlocked}`, admin.
- `DELETE /blocks` `{domain,rule}` → mesma resposta, admin. Regra global simples exata; remove uma ocorrência preservando variantes/regras alheias.
- `GET /audit` → `{items:[{id,action,domain,actor,status,createdAt,detail}]}`; últimas 50, admin. block/unblock; pending/confirmed/failed.

## Contas

Admin e autenticação forte recente para mutações:

- `GET /users` → `{items:[{id,name,username,role,status,createdAt}]}`, admin.
- `POST /users` `{name,username,role}` → `{user,token}`; convite, sem senha definida pelo admin.
- `POST /users/:id/invite` → `{token}` para conta pending; `POST /users/:id/reset` → `{token}` de reset.
- `POST /users/:id/revoke` → `{ok:true}`; revoga sessões/desafios.
- `PATCH /users/:id` `{name,username,role,status?}` → `{user}`; admin/viewer e pending/active/disabled. Não promove pending para active. Rejeita senha e campos mfaEnabled/mfa_enabled. Mudança de papel/estado revoga sessões/desafios.
- `DELETE /users/:id` → `{ok:true}`; não exclui própria conta ou último administrador ativo.

Histórico local segue disponível se resolvedor DNS falhar. Campos numéricos são números. Credenciais de serviço nunca vão ao frontend.
