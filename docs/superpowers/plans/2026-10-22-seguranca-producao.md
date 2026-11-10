# Plano de implementação: segurança de produção do Corz

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Colocar o Corz em produção restrita à rede interna/VPN com login próprio, MFA, permissões explícitas e correção dos achados da revisão de 22/10/2026.

**Architecture:** Express e React existentes; autenticação local com senha e TOTP, sessões opacas armazenadas no servidor e autorização aplicada no backend. Uma instância Node com SQLite em volume privado inicialmente; proxy HTTPS acessível somente pela rede interna/VPN. Nenhum Google/Microsoft/SSO ou serviço externo de identidade.

**Tech Stack:** Node LTS atualizado, Express, SQLite, React, biblioteca TOTP mantida, criptografia nativa para hashing de senhas e proteção de segredos; testes node:test e Playwright, scanner de imagem e teste HTTP em homologação.

**Status:** implementação local entregue para revisão em 23/10/2026; produção não liberada. Evidência e desvios em [relatório de implementação](../../implementacao-seguranca-2026-10-23.md). As caixas abaixo preservam o checklist original, incluindo gates operacionais ainda não executados. Escolhas de produto confirmadas: login próprio e rede interna/VPN. Host de produção, domínio interno, certificados, carga e responsáveis operacionais ainda devem ser definidos antes da implantação. Base: docs/seguranca-2026-10-22.md.

## Decisões propostas

- MFA obrigatório para todas as contas, inclusive administradores. Senha + aplicativo autenticador TOTP; nenhuma dependência de SMS ou e-mail para entrar.
- Sem cadastro público. O administrador cria uma conta pendente e fornece um convite de ativação de uso único por canal verificado; o destinatário escolhe a própria senha e cadastra MFA.
- Nunca emitir uma sessão de acesso ao painel após somente a senha. Estados separados: ativação, MFA pendente, recuperação limitada e sessão autenticada.
- Sem senha universal, backdoor ou bypass de MFA quando um serviço falhar.
- A aplicação inicialmente atende operadores da rede: administrador e leitor de rede. O leitor pode consultar toda a rede, mas não alterar regras nem contas. A aba Por usuário seleciona dispositivos; não representa isolamento de acesso. Renomear o perfil para deixar isso explícito. Não criar contas de funcionários comuns nesse perfil. Se houver essa necessidade, o escopo por dispositivo passa a ser uma tarefa obrigatória antes de fornecer essas contas.
- Acesso apenas por HTTPS interno/VPN; porta do Node inacessível diretamente aos clientes. VPN não substitui autenticação nem validação TLS.
- Uma instância ativa do aplicativo; múltiplas instâncias exigirão outra revisão do armazenamento, sessões e limites compartilhados.

## Políticas iniciais a validar em homologação

| Controle | Proposta |
|---|---|
| Senha | Mínimo 15 caracteres, máximo 128; aceitar espaços, gerenciadores e colagem; lista local de senhas comuns; sem troca periódica arbitrária |
| Hash | Biblioteca/implementação padrão; recalibrar scrypt com benchmark e parâmetros de segurança atuais; formato versionado e rehash após autenticação completa |
| TOTP | Passo 30 s, janela máxima ±1 passo, relógio sincronizado; impedir reutilização do mesmo passo aceito de forma atômica |
| Desafio de MFA | 5 minutos, finalidade única, vinculado à transação e conta, máximo 5 erros antes de invalidar |
| Sessão | 8 horas absolutas e 30 minutos sem interação do usuário; polling automático não renova atividade |
| Ação sensível | Reautenticação com senha + MFA realizada nos últimos 5 minutos |
| Recuperação | 10 códigos aleatórios de alta entropia, uso único, mostrados uma vez, hashes no banco |
| Convite/reset | Token aleatório, hash no banco, uso único, validade inicial de 30 minutos, consumo atômico |
| Backups | Diários, criptografados, fora do servidor; retenção inicial de 30 dias; ensaio de restauração |

Esses números são decisões iniciais de produto, não garantias de segurança. Validar capacidade do host, relógio, concorrência e experiência real. Definir RPO/RTO com o responsável pela operação antes de liberar.

## Ordem e dependências

1. Fechar exposição e atualizar runtime.
2. Preparar transporte e armazenamento seguros.
3. Migrar esquema e separar componentes de autenticação.
4. Implementar login completo, MFA e sessões.
5. Implementar ativação, recuperação e administração.
6. Aplicar autorização e limites, ampliar auditoria.
7. Tratar disponibilidade, backup e monitoramento.
8. Homologar, migrar e liberar.

Cada tarefa começa por um teste que reproduz a falha/contrato, executado antes da mudança. Ao terminar, executar testes focados, revisar o diff e registrar um commit isolado somente com os arquivos daquela tarefa, preservando os ajustes visuais existentes. Nenhuma etapa exige alterar dados reais para testar.

## Tarefa 1 — Eliminar exposição de arquivos e runtime antigo (P0)

Arquivos: server/index.mjs, server/config.mjs, vite.config.js, Dockerfile, package.json, package-lock.json, tests/server.test.mjs, tests/config.test.mjs; criar tests/static-security.test.mjs.

- [ ] Criar fixtures com arquivos fictícios de acesso, SQLite, WAL/SHM, backup e ambiente; testar acesso sem autenticação por URL normal, codificada e /@fs/.
- [ ] Executar `node --test tests/static-security.test.mjs` e registrar as falhas esperadas.
- [ ] Recusar a combinação production + --dev no início, antes de abrir banco, sincronização ou listener.
- [ ] No desenvolvimento, permitir servir apenas fontes/ativos necessários; excluir dados, backups, arquivos de acesso, segredos, .git e diretórios de operação. Não depender apenas do .gitignore nem de negar .env.
- [ ] Produção serve somente dist; caminhos sensíveis devem retornar 403/404, sem fallback da SPA nesses caminhos.
- [ ] Retirar banco/segredos da raiz de código e migrar fixtures e scripts de teste para não depender de .local-access.md.
- [ ] Atualizar Node local e ambas as etapas Docker para versão suportada com patches. Referência verificada na revisão: 24.22.1; conferir a versão corrigida disponível no momento da implementação e fixar imagem/digest validado.
- [ ] Executar `npm ci`, `npm run build`, `npm test` e `npm audit`; escanear a imagem final e o SO, não apenas npm.

Aceite: nenhuma fixture sensível é recuperável em nenhum modo; produção recusa dev; inventário registra versões e resultados dos scanners. Nenhuma falha alta/crítica aplicável fica aberta.

## Tarefa 2 — Transporte e segredos (P0)

Arquivos: server/config.mjs, server/resolver.mjs, compose.yaml, .env.example, scripts/backup.mjs, README.md; criar deploy/README.md e configuração de proxy apropriada ao host escolhido.

- [ ] Testar rejeição de APP_ORIGIN HTTP em produção, COOKIE_SECURE=false, URL resolvedor DNS remota HTTP e certificado inválido.
- [ ] Terminar HTTPS em proxy com certificado confiável pelos dispositivos; expor só nas interfaces internas/VPN. Certificado de CA interna é aceitável se instalado e validado.
- [ ] Configurar HTTPS do resolvedor DNS com validação de certificado. Alternativa permitida: túnel autenticado com endpoint HTTP estritamente loopback, documentação do caminho e teste do isolamento; não permitir um simples flag genérico para ignorar TLS.
- [ ] Configurar apenas proxies confiáveis por endereço; substituir headers recebidos do cliente; bloquear acesso direto ao Node. Testar spoofing de X-Forwarded-For/Proto.
- [ ] Conta de serviço dedicada, código somente leitura e volume de dados acessível apenas à conta e administradores. Windows: revisar ACLs reais e herança; Linux: dono e modos restritos, incluindo WAL, SHM e backups. Não remover acessos antes de garantir a operação/recuperação administrativa.
- [ ] Ler segredos de arquivos protegidos ou mecanismo de secrets do host; .env apenas se privado. Chave de criptografia MFA fora do banco e do backup de dados; plano separado de guarda/rotação da chave.
- [ ] Após provisionar acesso de recuperação validado, eliminar a cópia desnecessária de senha em .local-access.md. Preparar rotação das credenciais existentes e revogação das sessões no corte de produção; não apagar o único acesso administrativo antes disso.
- [ ] Testar autenticação no proxy real e o caminho até resolvedor DNS sem enviar credenciais a destinos externos de teste.

Aceite: navegador → proxy e servidor → resolvedor DNS protegidos; cliente comum não alcança porta do Node; conta local sem privilégio não lê nem altera segredos/banco.

## Tarefa 3 — Esquema e componentes de autenticação (P0)

Modificar server/db.mjs, server/auth.mjs e server/app.mjs; criar server/migrations/, server/auth/passwords.mjs, server/auth/mfa.mjs, server/auth/sessions.mjs, server/auth/challenges.mjs e server/auth/routes.mjs. Manter um adaptador dos exports atuais enquanto os testes migram; evitar refatorações não relacionadas.

- [ ] Escrever teste de migração de uma cópia sanitizada do esquema existente, incluindo rollback operacional por restauração.
- [ ] Introduzir versão de esquema e migrações transacionais idempotentes, sem execução parcial silenciosa.
- [ ] Contas: estado pending/active/disabled, data de mudança de credenciais, versão de autenticação e MFA confirmado.
- [ ] Segredos TOTP criptografados com cifra autenticada, nonce único e versão de chave; vincular autenticação criptográfica ao ID da conta. Não armazenar a chave no SQLite.
- [ ] Desafios/convites/recuperações: hash, finalidade, usuário, expiração, tentativas e marca de consumo. Separar da tabela de sessões completas.
- [ ] Sessões: hash do token, criação, atividade, vencimento absoluto, data de autenticação forte e versão das credenciais. Reusar o conceito de token opaco já existente.
- [ ] Manter a compatibilidade de leitura dos hashes atuais; migrar o custo apenas quando uma autenticação completa for bem-sucedida ou em reset.

Aceite: migração testada com contas existentes; perda de chave gera falha fechada, não acesso sem MFA; tokens/seeds nunca aparecem em logs ou respostas normais.

## Tarefa 4 — Login, MFA e sessões (P0)

Arquivos anteriores, src/Auth.jsx, src/api.js, src/App.jsx; criar telas/componentes de MFA e gestão de sessões, tests/mfa.test.mjs, tests/sessions.test.mjs e e2e/auth-security.spec.js.

- [ ] Testar que senha correta sem MFA não dá acesso a /clients, /domains, /overview, /users, /audit ou operações.
- [ ] Login retorna um desafio limitado; só verificação válida de TOTP emite sessão plena e novo token CSRF. Gerar novos identificadores em cada transição; não promover o mesmo token temporário.
- [ ] Selecionar biblioteca TOTP mantida, fixar versão e revisar dependências; não implementar o algoritmo OTP manualmente.
- [ ] Proteger cadastro de MFA: seed/QR somente no fluxo limitado, cache proibido, confirmação por código antes de ativar, expiração e descarte de cadastro abandonado.
- [ ] Testar códigos vencidos, repetidos, concorrentes, de outra conta, desafio expirado, limite de tentativas e cancelamento. Reutilização do mesmo passo TOTP deve falhar mesmo em pedidos concorrentes.
- [ ] Cookie de sessão em produção: __Host-corz_session, Secure, HttpOnly, SameSite=Strict, Path=/ e sem Domain. Credenciais e tokens não vão para localStorage nem URL.
- [ ] Aplicar expiração no servidor. Atividade depende de ações reais da UI por endpoint autenticado/CSRF protegido e limitado; consultas periódicas não prolongam a sessão. Documentar que isto não detecta presença humana se um token já foi roubado.
- [ ] Encerrar sessão atual ou todas; revogar ao desativar conta, trocar senha/perfil/MFA e recuperar acesso. Sessão antiga deve falhar na próxima requisição.
- [ ] Manter validação de Origin/CSRF em todas as mutações, inclusive etapas de autenticação com binding apropriado ao desafio; respostas genéricas para conta inexistente, desativada ou senha inválida.

Aceite: nenhum caminho alternativo entrega sessão completa sem o segundo fator; expirações, replay e revogação passam em testes HTTP, além dos testes de interface.

## Tarefa 5 — Ativação, recuperação e administração (P0)

Arquivos: server/auth/routes.mjs, server/auth/challenges.mjs, src/pages/Users.jsx; criar scripts/bootstrap-admin.mjs, scripts/recover-admin.mjs, tests/recovery.test.mjs e documentação operacional.

- [ ] Fechar /setup remoto em produção; provisionar primeiro administrador por comando local com acesso operacional privilegiado. Não passar senha/secrets em argumentos de CLI ou logs.
- [ ] Criar convites sem senha definida pelo administrador; token exibido uma vez em sessão reautenticada e entregue por canal verificado. Não enviar automaticamente mensagens nesta implementação.
- [ ] Convite abre apenas o fluxo de escolher senha e cadastrar MFA. Uso único atômico, expiração e invalidação ao emitir novo convite; redigir logs do proxy e não carregar recursos externos na tela de ativação.
- [ ] Emitir códigos de recuperação, armazenar apenas hashes e garantir uso único concorrente. Regeneração invalida o conjunto anterior e exige reautenticação forte.
- [ ] Senha + código de recuperação abre uma sessão restrita ao recadastro de MFA; sessão plena somente após novo fator confirmado. Revogar sessões e códigos anteriores ao concluir.
- [ ] Contrato de reset: token só autoriza definir uma nova senha; não autentica, não cadastra MFA e não é aceito como convite ou recuperação. Consumo atômico; ao concluir, revogar sessões e desafios da conta e exigir login com o MFA já cadastrado. Testar token vencido, repetido, concorrente e uso em finalidade diferente.
- [ ] Senha esquecida: reset por identidade verificada por administrador reautenticado; redefinir senha não remove MFA. Impedir reset arbitrário de outro administrador por um operador de menor permissão.
- [ ] Perda de senha e todos os fatores: recuperação operacional excepcional por comando local, com motivo/auditoria e revogação completa; gera ativação limitada e nunca acesso irrestrito. Documentar verificação de identidade e guarda de acesso ao host.
- [ ] Reautenticação para mudar senha/MFA, conceder admin, resetar credenciais ou revogar sessões alheias. Modal de confirmação de bloqueio não substitui a reautenticação para gestão de credenciais.
- [ ] Preservar último administrador ativo e impedir exclusão/desativação acidental de todos os administradores. Testar operações concorrentes.

Aceite: cenário de perda de celular e cenário de perda total exercitados; recuperação não permite contornar MFA por API ou interface. Não usar perguntas de segurança.

## Tarefa 6 — Autorização, limites e auditoria (P0)

Modificar server/app.mjs, server/db.mjs, src/pages/Users.jsx; criar server/authorization.mjs, server/auth/rate-limit.mjs, server/security-audit.mjs, tests/authorization.test.mjs e tests/rate-limit.test.mjs.

- [ ] Centralizar matriz: admin gere rede/contas; leitor de rede lê histórico/estado; apenas admin lê auditoria de segurança e detalhes de sessões. Rotas novas negam por padrão.
- [ ] Testar cada rota/método para anônimo, desafio MFA, conta desativada, leitor e admin. Testar IDs trocados e acesso direto à API, não apenas menus escondidos.
- [ ] Se forem necessárias contas individuais, criar vínculo explícito conta→dispositivos e aplicar o escopo também a agregados, seleção de clientes, busca, exportação e auditoria. Impedir acesso a IDs não autorizados; não assumir que nome/IP identifica uma pessoa de forma estável.
- [ ] Substituir contador atual por limites atômicos persistentes para uma instância SQLite: falhas por conta+IP, proteção ampla por IP e limite global de concorrência de hashes. Contas inexistentes também são limitadas, sem armazenar entradas ilimitadas; TTL e limpeza.
- [ ] MFA e recuperação: contadores persistentes por conta e finalidade, independentes do desafio, para TOTP, códigos de recuperação, ativação e reset; limitar também emissão de desafios/tokens. Criar novo desafio não zera falhas acumuladas. Testar renovação repetida de desafios e reinício do processo.
- [ ] Política inicial: 5 falhas por conta+IP em 15 minutos com atraso progressivo limitado; limite amplo por IP dimensionado para NAT/VPN; teto global calibrado pelo benchmark. Sucesso limpa apenas falhas daquele par, não controles globais. Evitar bloqueio permanente da conta provocado por terceiros.
- [ ] Testar reinício, concorrência, NAT, variações de caixa/rota, spoofing de proxy e login correto repetido sem bloqueio artificial. Não confiar em headers de proxy recebidos diretamente.
- [ ] Auditar login/senha/MFA/recuperação, sessões revogadas, mudanças de contas/perfis e regras. Registrar ator, alvo, horário, resultado, IP confiável e request ID; nunca senha, seed, QR, cookie, token ou código.
- [ ] Guardar auditoria de segurança separada do histórico de bloqueios; restringir leitura e enviar cópia para armazenamento operacional separado com acesso limitado. Definir retenção inicial de 90 dias e política de exclusão.

Aceite: matriz de permissões totalmente testada; evento crítico possui trilha; limite resiste a restart sem bloquear todos os usuários de um proxy.

## Tarefa 7 — Disponibilidade, backup e operação (P0/P1)

Arquivos: server/db.mjs, server/resolver.mjs, scripts/backup.mjs, compose.yaml, README.md; criar tests/resolver-limits.test.mjs, scripts/restore-check.mjs e procedimento de resposta a incidentes.

- [ ] Aplicar limite progressivo de bytes à resposta resolvedor DNS, abortando a leitura antes de exceder 20 MB; testar streaming grande, lento, truncado e JSON inválido. Manter timeout, redirects proibidos e destino configurado.
- [ ] Levar busca/paginação para SQL com índices adequados, evitando materializar todos os domínios no Node. Limitar custo dos períodos/consultas e medir com dados sintéticos equivalentes à retenção esperada.
- [ ] Definir volumes e limites CPU/memória; container sem root, filesystem de código readonly, sem privilégios adicionais, diretórios de escrita explicitamente mapeados. Garantir que o tratamento de falhas não abra acesso.
- [ ] Backups consistentes com SQLite WAL, criptografados e com destino externo; chave de MFA/backup guardada separadamente com cópia de recuperação controlada.
- [ ] Restaurar em ambiente isolado e revogar todas as sessões, desafios, convites e códigos pendentes restaurados; nunca recuperar uma sessão antiga como válida. Documentar alinhamento da versão de schema e das chaves.
- [ ] Antes de liberar uma restauração, reconciliar contas desativadas, perfis removidos e credenciais/MFA alterados após o backup com registro externo confiável. Sem esse registro, manter contas restauradas pendentes e exigir recuperação de identidade verificada e novos fatores, sem reutilizar senha/seed antiga como única prova. Testar backup anterior à desativação de conta e à troca de senha/MFA; a restauração não pode reativar acesso revogado.
- [ ] Alertar falhas repetidas de MFA/login, nova conta admin, recuperação administrativa, backup atrasado e falha de sincronização. Configurar destino real de alertas na implantação.
- [ ] Verificar relógio/NTP, renovação de certificados, capacidade de disco e rotina de atualização de dependências/runtime/imagem.

Aceite: restauração demonstrada, limites medidos sob carga esperada e alerta de teste recebido. Otimizações adicionais de escala podem ficar em P1 se os testes demonstrarem margem suficiente; controle de bytes, backup e limites de recursos são bloqueadores.

## Tarefa 8 — Homologação e entrada em produção (gate)

- [ ] Criar homologação com o mesmo proxy, TLS e modelo de armazenamento, sem credenciais/histórico reais nos testes automatizados.
- [ ] Executar `npm ci`, `npm run build`, `npm test`, `npx playwright test e2e/auth-security.spec.js` e testes de autorização, recuperação e exposição. Conservar os testes visuais existentes; rodar mutações de integração só contra resolvedor DNS de teste.
- [ ] Executar `npm audit --omit=dev` e auditoria completa; escanear a imagem final. Revisar aplicabilidade de achados, não dispensar Node/OS porque npm passou.
- [ ] Fazer DAST em homologação: arquivos, sessão, CSRF, replay MFA, recuperação, IDOR, redirecionamento, headers e HTTPS; nenhum teste de carga no ambiente real.
- [ ] Verificar por outro dispositivo interno que apenas o proxy é acessível e que origem fora da rede/VPN não chega ao painel; registrar evidência do firewall.
- [ ] Preparar backup e restauração antes da migração. Janela de manutenção; revogar sessões antigas; ativar administradores com MFA; validar recuperação; migrar demais contas como pendentes, sem bypass de MFA para usuários antigos.
- [ ] Trocar credenciais previamente mantidas em texto claro e credenciais resolvedor DNS no corte coordenado, após testar o novo caminho. Interromper se integração ou recuperação falhar.
- [ ] Rollback retorna a uma versão endurecida compatível com o banco restaurado e mantém a exposição externa fechada. Nunca reabrir dev para recuperar serviço.
- [ ] Obter aceite do responsável por operação após registrar testes e riscos residuais. Plano não equivale a autorização automática para publicar, trocar credenciais ou alterar firewall.

### Critérios objetivos de liberação

1. Nenhum dado/segredo é servido sem autenticação, e nenhum recurso privado funciona com apenas a senha.
2. MFA, recuperação, sessões e permissões passam nos testes negativos e concorrentes.
3. HTTPS válido nos caminhos previstos, ACLs privadas e runtime/imagem corrigidos.
4. Nenhum achado alto/crítico aplicável aberto; riscos médios com correção ou aceitação explícita e documentada.
5. Backup restaurado, recuperação administrativa ensaiada, alertas e responsáveis definidos.
6. Não há registro de segredos no bundle, repositório, logs ou artefatos de CI.

## Entregas

- Código e migrações com testes de regressão para cada achado.
- Guia de instalação segura para o host escolhido, incluindo certificados, firewall, ACLs e secrets.
- Guia de primeiro acesso, MFA, perda de celular, revogação, backup/restauração e incidentes.
- Matriz de permissões, inventário de versões e relatório de homologação.

## Referências de projeto

Aplicar recomendações com os parâmetros e a arquitetura acima; não copiar exemplos de autenticação sem revisão.
- Fluxos MFA e recuperação: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
- Sessões e reautenticação: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- Recuperação de senha: https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
- Senhas e limites: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- Runtime de referência: https://nodejs.org/en/blog/release/v24.22.1

