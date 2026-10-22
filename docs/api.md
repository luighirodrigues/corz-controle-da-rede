# Contrato do painel

JSON, mesma origem, prefixo `/api`. Erros: `{ "error": "mensagem em português" }`. Papéis: `admin`, `viewer`. ID de usuário numérico. Mutações autenticadas exigem cabeçalho `X-CSRF-Token` recebido na sessão; todas as mutações validam Origin. Setup/login validam Origin e formato JSON, mas não exigem sessão anterior.

- `GET /session`: `{user, csrfToken, setupRequired}`. Usuário `{id,name,username,role}` ou null.
- `POST /setup`: `{token,name,username,password}` → mesma resposta de sessão; grava cookie.
- `POST /login`: `{username,password}` → sessão; grava cookie.
- `POST /logout`: `{}` → `{ok:true}`.
- `GET /status`: `{adguard:{connected,version,protectionEnabled,error},sync:{running,lastSuccess,lastError,importedCount,oldestQuery,latestQuery,complete,gaps},retentionDays}`.
- `GET /clients`: `{items:[{id,name,queries}]}`. `id` é IP/client ID.
- `GET /overview`: `{totals:{queries,blocked,domains,clients},series:[{time,queries,blocked}],topDomains:[{domain,queries,blocked,lastSeen}],topBlocked:[{domain,queries,blocked,lastSeen}],period:{from,to}}`.
- `GET /domains`: `{items:[{domain,queries,blocked,lastSeen,isBlocked}],total,page,pageSize}`.
- Filtros de overview/domains: `range=24h|7d|30d|custom`, `from=YYYY-MM-DD`, `to=YYYY-MM-DD` (ambas datas inclusivas de São Paulo), `client`. Domínios também `search`, `page`, `pageSize` (padrão 20, máximo 100). `lastSeen`, `time`, datas de auditoria em ISO UTC.
- `POST /sync`: `{}` → `{ok:true}`; admin, dispara ou aguarda sincronização. Status consultável separadamente.
- `GET /blocks`: `{items:[{domain,rule,managed,createdAt,createdBy}],otherRulesCount,stale,error}`. Apenas regras globais simples são removíveis; `managed` indica autoria conhecida do painel. Origem externa: autor/data null. Resposta indisponível pode usar cache com stale=true.
- `POST /blocks`: `{domain}` → `{message,confirmed,domain,stillBlocked}`; admin.
- `DELETE /blocks`: `{domain,rule}` → mesma resposta; admin. `rule` deve corresponder exatamente a uma regra global simples retornada na listagem e ao domínio informado. Remove somente uma ocorrência dessa regra, preservando variantes e regras alheias.
- `GET /audit`: `{items:[{id,action,domain,actor,status,createdAt,detail}]}`; últimas 50 operações. Ação `block` ou `unblock`; status `pending`, `confirmed`, `failed`.
- `GET /users`: `{items:[{id,name,username,role,createdAt}]}`; admin.
- `POST /users`: `{name,username,password,role}` → `{user}`; admin.
- `PATCH /users/:id`: `{name,username,role,password?}` → `{user}`; senha vazia não altera. Admin. Alteração de senha/perfil revoga sessões.
- `DELETE /users/:id`: sem payload → `{ok:true}`; admin. Não permite excluir a própria conta nem eliminar/rebaixar o último admin.

As respostas de histórico local continuam disponíveis quando o AdGuard falha. Campos numéricos em JSON são números. Nunca enviar credenciais de serviço para o frontend.
