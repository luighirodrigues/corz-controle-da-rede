> Política atual: MFA opcional por conta. Recuperação operacional preserva a política MFA e exige novo convite após verificar identidade. Restauração de snapshot força novo fator confirmado, pois o backup não prova a política mais recente.

# Operação, identidade e incidentes

## Primeiro acesso e administração

Produção: `npm run db:migrate` e `node --env-file-if-exists=.env scripts/bootstrap-admin.mjs` em terminal local privado, com o PostgreSQL vazio, `DATABASE_URL_FILE` explícito e o servidor parado. O banco começa vazio: contas, sessões e histórico do SQLite anterior não são importados. Convite expira em 30 minutos e é mostrado uma vez. Entrega manual por canal verificado, nunca em URL/chat público. Pessoa usa **Ativar convite**, escolhe senha 15–128 caracteres e recebe sessão sem MFA. Pode ativar MFA em Segurança da conta; confirme a chave no autenticador e guarde os dez códigos em cofre separado do celular.

Em **Segurança da conta**, senha reautentica por cinco minutos; com MFA ativado também é exigido código novo. Código TOTP aceito não pode ser reutilizado, inclusive no mesmo intervalo de 30 segundos: aguarde novo código ao reautenticar após login. Sessão dura até oito horas ou trinta minutos sem interação; polling não renova atividade. Endpoint de atividade não comprova presença humana se token já foi roubado.

Administrador cria convite, reedita perfil/estado, reemite convite pendente, emite reset e revoga sessões em **Usuários**. Todas essas mutações exigem autenticação forte recente; último administrador ativo é preservado. Leitor consulta toda a rede, sem contas, auditoria ou mutações. Token de reset apenas define nova senha, revoga sessões/desafios e exige novo login e preserva a política MFA existente. Não remove o fator.

Perda do celular: na tela inicial use **Perdi meu autenticador**, senha e um código de recuperação. Fator antigo/sessões/códigos são invalidados imediatamente; fluxo limitado exige cadastrar/confirmar novo fator para liberar painel. Guarde novo conjunto. Troca planejada usa esse mesmo fluxo.

Perda de senha: administrador reautenticado confirma identidade por canal organizacional e emite reset. Perda de senha e de todos os fatores: operador privilegiado verifica identidade fora do painel e executa `node --env-file-if-exists=.env scripts/recover-admin.mjs` em terminal privado. Registra motivo/referência, revoga tudo e emite convite limitado; não dá sessão irrestrita. Não registre documentos pessoais nem segredos no motivo. Não há bypass de MFA. Chave MFA perdida/corrompida falha fechada: restaurar cópia controlada da chave ou recuperação verificada por identidade.

## Backup, restauração e chaves

Agende `npm run backup` diariamente sob conta privada, com `DATABASE_URL_FILE`, `BACKUP_DIR` externo ao servidor e `BACKUP_KEY_FILE` independente. O formato `CORZBK01` usa AES-256-GCM sobre um dump PostgreSQL custom (`pg_dump --format=custom`) e exige os clientes 17 (`psql`, `pg_dump` e `pg_restore`) no host que executa os scripts. O dump é cifrado por pipe, sem gravar texto claro em diretório temporário. Retenção inicial 30 dias; responsável valida cópia externa e exclusão, sem apagar último backup válido. Não copie o diretório de dados do PostgreSQL de um processo ativo; use o dump.

Ensaio: defina `RESTORE_DATABASE_URL_FILE` com um PostgreSQL **descartável e vazio**, diferente da origem e do banco do painel, e execute `node --env-file-if-exists=.env scripts/restore-check.mjs backup.enc --confirm`. A origem padrão é o banco do painel (`DATABASE_URL/_FILE`); defina `RESTORE_SOURCE_URL` somente quando o backup vier de outra base. A comparação usa banco e endpoint efetivo: alias de loopback (`localhost`, `127.0.0.1`, `::1`, ponto final) e host resolvido para o mesmo endereço contam como o mesmo destino; trocar só o usuário não torna o destino novo. Parâmetros de URL que redirecionam a conexão são recusados. O script autentica o envelope AES-GCM antes de gerar SQL, usa `pg_restore` e `psql -X` com `ON_ERROR_STOP`, e executa check de vazio (relações, tipos, funções, extensões e large objects), restauração e quarentena na mesma transação com trava que serializa ensaios concorrentes. Falha intermediária faz rollback e não executa `DROP SCHEMA`; a quarentena apaga sessões/desafios/códigos/limites, invalida senha/fator e coloca TODAS as contas pendentes; os demais dados sintéticos do ensaio são preservados. O sucesso só é reportado após confirmar a quarentena na base. Não basta recuperar seed antigo. Compare contas, revogações e perfis com registro externo confiável posterior ao backup. Reconfirme identidade e emita novos convites, mantendo desativadas as contas revogadas; administrador é recuperado pelo comando local e demais contas pelo administrador verificado. Sem registro confiável, mantenha quarentena até verificar cada identidade. Use mesma versão/chaves compatíveis, PostgreSQL com TLS verificado quando remoto (`sslmode=verify-full`), rede isolada e resolvedor DNS falso no ensaio. Para trocar banco real, pare o processo, mantenha cópia do estado anterior e rode a migração; nunca substitua com o painel aberto ou com duas instâncias ativas.

MFA usa envelope autenticado v1 vinculado ao ID. Rotação de chave exige recuperar identidades/fatores ou procedimento de recifragem validado; não apenas sobrescrever chave. Guarde chave MFA/backup e recuperação administrativa separadas do backup. Revalide acesso de recuperação após qualquer rotação.

## Auditoria e alertas

Auditoria de segurança separada do histórico de regras, retenção local 90 dias; acesso API somente admin. Não contém senha/seed/token/cookie/código. Cópia externa deve ser privada e append-only no destino aprovado. Adaptador local somente leitura:

```sh
node --env-file-if-exists=.env scripts/security-operations.mjs export 0
node --env-file-if-exists=.env scripts/security-operations.mjs check
```

Export emite NDJSON (até 10 mil eventos por execução); scheduler guarda último ID entregue somente após confirmação do destino e repete até esvaziar lote. Deduplicar por ID+identidade do banco; restauração inicia novo cursor/identidade operacional. Não enviar stdout a logs públicos. Check retorna JSON e exit 2 quando há cinco falhas em 15 minutos, alteração/criação de conta ou recuperação, sincronização ausente/falha/atrasada >5 minutos, ou backup .enc ausente/atrasado >26h. Isso é adaptador local, não alerta já entregue; scheduler/ingest/retenção externa/destino devem ser configurados e testados no host. Deduplicar eventos para evitar notificações repetidas. Alterações de conta são alertadas conservadoramente, incluindo promoção admin. Falha de execução retorna exit 1 e também deve alertar.

Operador verifica diariamente backup/sync/disco e eventos; monitora NTP e deriva de relógio (TOTP ±1 passo), renovação de certificados e falhas TLS, uso de CPU/memória e atualizações de runtime/dependências/imagem. Faça simulação de alerta e registre recebimento real antes de liberar.

## Senhas e capacidade

Hash versionado nos parâmetros: scrypt N32768 r8 p3; leitura dos hashes legados p1. Com MFA ativado, o rehash é preparado criptografado no desafio, sem persistir senha, e só gravado após MFA válido. Com MFA desativado, é gravado depois da senha válida e da revalidação do estado da conta. Até quatro cálculos simultâneos, cerca de 32 MiB por cálculo; políticas de recursos exigem benchmark no host. Execute `node scripts/benchmark-passwords.mjs` com dados sintéticos. Não aumente paralelismo sem medir memória/latência. Cinco falhas por conta+IP/15min, com espera assíncrona progressiva100/200/400/800/1000ms nas falhas, limites MFA por conta persistem entre desafios e reinícios; limite amplo por IP deve ser calibrado para NAT/VPN. Não há bloqueio permanente; tente novamente após janela. Desafios opacos limitados são bearer mantidos em memória da UI e vinculados a conta/finalidade/versão; Origin protege transições. Não há segundo cookie de binding ao navegador: trate roubo de desafio como incidente e valide risco no gate de homologação.

## Incidente e gate de liberação

Restrinja acesso no proxy/firewall, preserve evidência privada e exporte auditoria; identifique contas/sessões e revogue com administrador forte. Se credenciais/fatores comprometidos, recupere identidades e rode reset/recadastro coordenado. Host/chaves comprometidos exigem reconstrução limpa e rotação; não confie somente em apagar sessões. Verifique resolvedor DNS/regras e convergência. Não exponha segredos na evidência. Responsável aprova retorno após restauração/reconciliação e testes.

Ainda dependem do host: responsáveis/RPO/RTO/carga, HTTPS válido dos dois caminhos, ACLs e leitura por conta comum, proxy real e spoofing, evidência firewall interno/externo, relógio/certificados/disco, scheduler de backup/destino fora do servidor, cópia externa de auditoria/alerta recebido e ensaio operacional. Nenhum deploy, credencial real, ACL, banco real ou firewall foi alterado por esta implementação. Aprovação operacional é obrigatória; código/testes locais não equivalem a produção liberada.

