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

- `GET /status` → `{adguard:{connected,version,protectionEnabled,error},sync:{running,lastSuccess,lastError,importedCount,oldestQuery,latestQuery,complete,gaps},retentionDays}`.
- `GET /clients` → `{items:[{id,name,queries}]}`; id IP/client ID.
- `GET /overview` → `{totals:{queries,blocked,domains,clients},series:[{time,queries,blocked}],topDomains:[{domain,queries,blocked,lastSeen}],topBlocked:[{domain,queries,blocked,lastSeen}],period:{from,to}}`.
- `GET /domains` → `{items:[{domain,queries,blocked,lastSeen,isBlocked}],total,page,pageSize}`.
- `GET /site-clients` → `{domain,items:[{id,name,queries,blocked,lastSeen}],totals:{queries,blocked,clients},isBlocked,period:{from,to}}`; dispositivos que consultaram o site, por consultas decrescentes (até 500). `domain` obrigatório, minúsculo, 1–253 caracteres (400 `Site inválido.`); `range`, `from`, `to` como abaixo; ignora `client`. `name` vem do diretório de dispositivos, depois do log, depois do id.
- Filtros overview/domains/site-clients: `range=24h|7d|30d|custom`, `from=YYYY-MM-DD`, `to=YYYY-MM-DD` inclusivas São Paulo, `client`; domains também search/page/pageSize (20 padrão, 100 máximo). Datas ISO UTC.
- Faixa de horário (rotas com filtros: `/overview`, `/domains`, `/site-clients`, `/insights`, `/latency`): `hourFrom` e `hourTo` em `HH:MM`, sempre juntos, horário de Brasília (UTC−3 fixo). O início entra e o fim não (`>= início AND < fim`); início maior que o fim cruza a meia-noite. Formato inválido, só um dos dois ou início igual ao fim → 400 `Faixa de horário inválida.` Valores vazios equivalem a ausentes.
- `GET /insights` → `{period,window:{from,to}|null,sites:{items:[{domain,queries}],others,total,hidden:{queries,domains,applied}},apps:{items:[{id,name,queries,icon}],others,identified,identifiedPct},devices:[{id,name,queries,blocked}],heatmap:[{weekday,hour,queries}]}`; leitor e admin. Filtros: `range`, `from`, `to`, `client`, `hourFrom`, `hourTo`, `showHidden=1`. `sites` e `apps` trazem o top 5 e o restante em `others`; contam consultas DNS, não visitas. Sem `showHidden`, domínios da lista oculta (e seus subdomínios) saem de `sites`, `apps` e do total; `hidden` informa quanto saiu (`applied:false` quando `showHidden`). `apps` liga cada hostname ao catálogo de serviços do AdGuard subindo os rótulos; `icon` é um `data:image/svg+xml;base64` ou null; `identifiedPct` é a parcela do total identificada. `devices`: top 10, nome como em `/clients`. `heatmap`: só células com consultas, `weekday` 0=domingo…6=sábado e `hour` 0–23 em Brasília; ignora `hourFrom`/`hourTo`.
- `GET /latency` → `{period,availableFrom,summary:{avgMs,p95Ms,cachedPct,avgAllMs,upstreamQueries},series:[{time,avgMs,queries}],upstreams:[{upstream,avgMs,queries}],slowDomains:[{domain,avgMs,queries}]}`; leitor e admin. Filtros: `range`, `from`, `to`, `client`. Valores em ms. `avgMs`, `p95Ms`, `series`, `upstreams` e `slowDomains` consideram só respostas sem cache e não bloqueadas que foram a um servidor DNS; `avgAllMs` inclui cache e bloqueios (próximo da tela do AdGuard); `cachedPct` é sobre as consultas com tempo registrado. `series`: buckets de 1 hora até 2 dias e de 1 dia acima, `avgMs` null em buckets sem dados. `slowDomains` exige 20 consultas, top 10. `availableFrom`: primeira consulta com tempo registrado (null se nenhuma). Mede o tempo do AdGuard para resolver o nome, não a latência do link.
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

Histórico local segue disponível se AdGuard falhar. Campos numéricos são números. Credenciais de serviço nunca vão ao frontend.
