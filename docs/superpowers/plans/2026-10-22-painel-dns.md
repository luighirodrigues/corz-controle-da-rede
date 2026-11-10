# Painel Corz Implementation Plan

> **For agentic workers:** Use superpowers:subagent-driven-development or superpowers:executing-plans to implement task-by-task. Follow tests first for behavior and review spec compliance before code quality.

**Goal:** Entregar o sistema do RESUMO.md e da proposta discutida, executável localmente e em Docker, integrado ao resolvedor DNS existente.

**Architecture:** API Node.js no mesmo domínio do frontend React. SQLite persistente para autenticação, consultas DNS e auditoria; coletor periódico e cliente resolvedor DNS com verificação de convergência das regras.

**Tech Stack:** Node.js 24, Express, node:sqlite, tldts, React, Vite, node:test.

## Organização e decisões

- `server/config.mjs`: ambiente, limites e segredos.
- `server/db.mjs`: schema SQLite, transações e consultas agregadas.
- `server/auth.mjs`: hash de senha, sessão e autorização.
- `server/resolver.mjs`: transporte e contratos do resolvedor DNS.
- `server/sync.mjs`: coleta e retomada sem duplicação.
- `server/blocks.mjs`: preservação de regras, auditoria e confirmação.
- `server/app.mjs`: rotas e proteção de origem/CSRF.
- `server/index.mjs`: inicialização, agendamento e encerramento.
- `tests/*.test.mjs`: testes reais com SQLite temporário e servidor resolvedor DNS local simulado.
- `src/`: interface React, páginas, componentes e estilos.
- `docs/api.md`: contrato compartilhado do frontend/backend.
- `README.md`, `.env.example`, `Dockerfile`, `compose.yaml`: instalação e operação.

O projeto ainda não tem Git nem código; iniciar repositório em branch própria sem mover os documentos existentes. Nenhum worktree adicional é necessário para isolar um repositório vazio. Segredos reais somente em `.env` ignorado, nunca em testes, docs ou bundle.

## Task 1: Base, persistência e autenticação

- [x] Escrever `tests/auth.test.mjs`: setup com token, login incorreto, sessão válida, CSRF, leitura sem escrita, último administrador, revogação de sessão e persistência após reabrir SQLite.
- [x] Executar `node --test tests/auth.test.mjs` e confirmar falha por comportamento ausente.
- [x] Implementar módulos de DB, auth, configuração e rotas mínimas. Scrypt com salt e parâmetros explícitos; sessão aleatória armazenada como hash; cookies HttpOnly/SameSite; rate limit e origem configurada.
- [x] Executar o teste e corrigir até passar. Criar primeiro administrador somente com token de instalação; não reutilizar credencial do resolvedor DNS no painel.

## Task 2: Coletor e agregações

- [x] Escrever `tests/sync.test.mjs`: agrupamento `com.br`, nomes locais, timestamps nanosegundos, registros idênticos, paginação, novas consultas durante coleta, falha parcial/retomada e filtros por período/cliente.
- [x] Executar o teste, confirmar falha e implementar `server/resolver.mjs`, `server/sync.mjs` e consultas do DB.
- [x] Inspecionar o contrato real de querylog/paginação antes de fixar o algoritmo. Documentar limitação inevitável se a API não fornecer IDs estáveis; não descartar silenciosamente eventos idênticos.
- [x] Definir bloqueada como motivos `Filtered*`, exceto whitelist; manter consultas de infraestrutura nos totais, fora do ranking de domínios registráveis quando não houver domínio válido.
- [x] Executar testes e validar coleta real de leitura. Mostrar cobertura, sincronização inicial, falhas e retenção de 90 dias configurável.

## Task 3: Bloqueios e auditoria

- [x] Escrever `tests/blocks.test.mjs`: regras alheias preservadas, adição idempotente, remoção exata usando `{domain,rule}` (incluindo variantes de regra para o mesmo domínio), mudança concorrente, atraso do filtro, timeout ambíguo e auditoria.
- [x] Executar e confirmar falha; implementar fila de escrita, leitura antes/depois, sondagens limitadas de `check_host`, reconciliação de tentativas pendentes.
- [x] Executar testes e ciclo real autorizado `example.com`, conferindo domínio, subdomínio e limpeza.

## Task 4: Interface completa

- [x] Implementar `src/api.js`, `src/App.jsx`, componentes e CSS segundo `docs/api.md` e os tokens visuais da spec.
- [x] Entregar setup/login; visão geral com filtros e gráfico; lista de domínios paginada; bloqueados com autoria e histórico; usuários com criação, edição e remoção.
- [x] Implementar confirmação de alcance dos bloqueios, erros acionáveis, loading, vazio, status desatualizado e permissões visuais. Usar autorização do backend como fonte de segurança.
- [x] Executar `npm run build` e os testes automatizados de interface.
- [x] Abrir a aplicação em navegador real e verificar interações, desktop e celular, foco/teclado e ausência de overflow geral.

## Task 5: Entrega e revisão

- [x] Escrever Dockerfile multi-stage, Compose com volume e porta 3080, `.env.example`, README, backup consistente e inicialização local.
- [x] Fazer revisão da conformidade com spec e depois revisão de segurança/qualidade; corrigir problemas reais encontrados.
- [x] Executar `npm test` e `npm run build` após as correções; executar o app contra o resolvedor DNS real e verificar status, dados, login e bloqueio/desbloqueio pelo sistema.
- [x] Verificar nenhum segredo rastreado ou presente no bundle; atualizar docs de evidências, plano e status da spec.
- [x] Entregar URL local funcionando e instruções para o servidor. Não alegar implantação remota sem acesso ao host; não alterar o AR280.

## Evidência de aceite

Testes de backend devem provar efeitos observáveis, não espelhar implementação. QA de navegador deve verificar as cinco telas com dados reais, perfis admin/leitura e mutações de teste restauradas. Docker será validado com build/run quando o engine estiver disponível; na ausência, indicar a limitação sem declarar essa execução verificada.

## Estado em 22/10/2026

33 testes passando, build e Compose/imagem/volume verificados, ciclo real de bloqueio/desbloqueio e usuários concluído com limpeza. A revisão visual em navegador real está pendente porque o controle do navegador está desconectado; foi solicitada reconexão ou uso explícito de Playwright. Não declarar esse gate concluído. Evidências em `docs/VERIFICACAO.md`.

Na continuação, o painel e `/api/session` responderam HTTP 200. O inventário do controle de navegador continuou vazio. O checklist foi corrigido para separar o build já verificado da revisão visual ainda pendente; a URL e as instruções já foram entregues.

Após autorização explícita de Playwright, a revisão visual foi concluída em desktop e celular. O feedback do usuário simplificou a navegação para Ranking, Bloqueados e Usuários. As verificações e correções finais estão registradas em `docs/VERIFICACAO.md` e no plano `2026-10-22-interface-sucinta.md`.
