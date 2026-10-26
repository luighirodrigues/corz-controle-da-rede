# MFA opcional — plano de implementação

**Objetivo:** login próprio por senha como padrão, com MFA opcional por conta e controles para ativar/desativar em Segurança da conta.
**Arquitetura:** estado explícito de MFA independente de status active/pending/disabled. Contas novas entram sem MFA; contas existentes com MFA confirmado preservam sua proteção. Pending de convite, recuperação ou restauração jamais significa MFA desativado com acesso permitido. Node/Express/SQLite + React/otplib.
**Autorização:** usuário solicitou planejar, executar com Sol 6.1 medium e validar nesta sessão. Preservar alterações anteriores; não editar banco/.env/credenciais reais, não fazer deploy/commit.

## Contrato

- Novas contas ativadas via convite e setup local de desenvolvimento escolhem senha e recebem sessão, sem cadastro TOTP obrigatório.
- Login de conta active com MFA disabled: senha válida basta. Com MFA enabled: somente senha gera desafio, sem acesso privado. Credenciais inválidas/conta pending/disabled falham.
- Migração v2 preserva MFA confirmado de contas existentes. Contas pendentes seguem pendentes. Não transformar perda de seed/recovery em downgrade silencioso.
- Ativar: usuário autenticado confirma senha/reauth recente e inicia desafio de enrollment vinculado à conta/versão/finalidade; MFA só fica enabled depois de TOTP válido. Cancelar/expirar não altera login atual. Início repetido invalida enrollment anterior. Confirmar revoga sessões e desafios anteriores, emite sessão nova e dez códigos de recuperação.
- Desativar: ação explícita com confirmação na UI e validação no backend da senha atual + TOTP atual (não basta sessão que acabou de logar). Atualização atômica limpa seed, replay state, códigos e desafios, incrementa auth_version e encerra sessões. Volta ao login com senha. Nunca aceitar mfaEnabled em PATCH genérico de contas.
- Reautenticação de operações sensíveis: senha se MFA disabled; senha+TOTP se enabled. Conferir estado/auth_version/sessão novamente após awaits para evitar corrida com desativação/revogação/troca de fator.
- Recuperação de MFA continua exigindo senha+código único e deixa conta pending até novo fator confirmado. Reset de senha preserva estado MFA e nunca autentica. Scripts de recuperação/quarentena não liberam acesso sozinho.
- Códigos de recuperação só disponíveis com MFA enabled. Mudança de fator existente preserva fluxo seguro; não reutilizar /auth/enroll de finalidade diferente. Limites, atraso progressivo, Origin/CSRF, auditoria e expiração permanecem.
- Somente titular gerencia fator via tela Segurança; admin vê estado se útil, mas não ganha toggle de bypass para terceiros. Estado público booleano mfaEnabled, nunca segredo.

## Tarefas sequenciais (um implementador, revisão pelo principal)

- [x] 1. Testes negativos e positivos em tests/optional-mfa.test.mjs antes de mudar comportamento: senha sem MFA, fator obrigatório quando enabled, enrollment cancelado/expirado, disable sem identidade negado, revogação/concorrência, reset/recovery/quarentena e migração idempotente.
- [x] 2. server/migrations/security.mjs: schema v2 e backfill. server/auth.mjs: publicUser mfaEnabled, emissão/leitura sessão conforme status+estado, reauth apropriada. Nunca interpretar segredo nulo de conta MFA enabled como disabled.
- [x] 3. server/auth/routes.mjs e challenges: login opcional, setup/convite padrão sem MFA, endpoints dedicados para iniciar ativação e desativar, confirmação segura e auditoria. Adaptar admin PATCH sem promover pending para active apenas pela ausência do fator. Ajustar scripts/recover-admin.mjs e restore-check se o novo estado requer limpeza/consistência.
- [x] 4. src/SecuritySettings.jsx: status claro, botão Ativar MFA (discreto verde), Desativar MFA (discreto vermelho) com confirmação, enrollment/cancelar/códigos; campo TOTP só quando aplicável. Atualizar estado de sessão App/api depois de ativar. src/Auth.jsx sem exigência TOTP em setup/convite. Manter tema claro/escuro/mobile.
- [x] 5. Atualizar fixture activate para criar explicitamente conta com MFA nos testes legados, sem apagar cobertura. Atualizar e2e/auth-security.spec.js e adicionar fluxo opcional completo. Não desabilitar testes de segurança para obter PASS.
- [x] 6. Atualizar docs/api.md, operação e README, distinguir plano histórico MFA obrigatório da política nova. Rodar npm test, npm run build e E2E isolado em porta diferente de3187 que está aberta para usuário.
- [x] 7. Principal revisa diff, testes independentes de estados/permissões/concorrência, Node24.22.1 Docker se disponível, navegador desktop/mobile. Reiniciar apenas fixture sintética3187 após validar e deixar aberta para teste, avisando que reinício recria dados fictícios.

## Aceite

Senha é login padrão; ativar/desativar funciona pela interface e pela política backend. Nenhuma conta MFA enabled consegue entrar só por senha e nenhuma conta pending recupera acesso por ausência de segredo. Ativação só confirma após código correto; desativação exige identidade e invalida material antigo. Sem regressões nas outras proteções.

## Resultado da revisão — 23/10/2026

Implementado pelo subagente Sol 6.1 medium e revisado pelo agente principal. Novas contas usam senha por padrão. Segurança da conta oferece ativar/confirmar/cancelar/desativar MFA. Contas anteriormente protegidas mantêm MFA; falta/corrupção do fator nunca autoriza login somente por senha. Na migração v1, contas active e disabled mantêm a exigência, inclusive quando o segredo está ausente; a regressão para disabled foi reproduzida e corrigida durante revisão. Migração de versão0 preserva quarentena sem impor MFA inexistente.

Validação final: 74/74 testes no Node24.22.1 do Docker, incluindo sete testes independentes; build Vite local e Docker aprovado. Fluxo E2E completo aprovado em desktop pelo implementador e em mobile390×844 pelo revisor, usando fixtures distintas e interface compilada. Inclui senha sem MFA, cancelar/ativar, login protegido, recuperação, desativação e novo login por senha. Inspeção visual dos temas claro/escuro sem overflow horizontal; contraste do botão de ativação ajustado. Aviso HMR entre fixtures unitárias não causou falha; teste E2E compilado não utiliza HMR.

Recuperação operacional preserva a opção da conta e exige identidade verificada/novo convite. Restauração de backup continua exigindo fator novo após quarentena, pois snapshot pode ser anterior à alteração da política; exceção descrita no guia operacional. Configuração de produção continua sujeita aos gates anteriores.

Servidor sintético3187 reiniciado com a interface compilada, sem acesso ao banco/credenciais reais. Dados de teste anteriores foram recriados; token de instalação de fixture permanece browser-fixture-install-token. Sem deploy e sem commit.
