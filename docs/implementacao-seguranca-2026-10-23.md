# Evidência de implementação de segurança — 23/10/2026

Implementação local concluída para revisão; **produção não liberada**. Nenhuma credencial real, `.env`, ACL real, banco/histórico real, firewall ou resolvedor DNS real foi alterado. Sem deploy e sem commit misturando alterações visuais preexistentes.

## Código entregue

- Allowlist de estáticos em dev, dist exclusivo em produção e rejeição production+dev antes de abrir banco.
- Transporte validado, secrets por arquivos, IPs de proxy explícitos, container sem root/readonly/limites.
- Migração transacional/idempotente que deixa contas antigas pendentes e revoga sessões legadas.
- Senha 15–128, lista local comum, scrypt N32768 r8 p3, leitura p1 e rehash somente após MFA completo; até quatro cálculos concorrentes.
- TOTP otplib13.5.0, seeds AES-GCM vinculados à conta, desafios por finalidade/versão com expiração/tentativas; replay atômico.
- Ativação sem senha escolhida pelo administrador, reset sem remoção de MFA, recuperação limitada que invalida fator anterior, bootstrap/recuperação locais.
- Sessões opacas/CSRF, oito horas absolutas e trinta minutos idle sem renovação por polling; reautenticação para credenciais/admin; revogação invalida desafios pendentes.
- Leitor da rede inteira, proteção último admin ativo, matriz backend, limites persistentes por conta/IP/finalidade, auditoria separada.
- resolvedor DNS aborta além de20MiB/timeout/redirect/JSON inválido; busca/paginação SQL.
- Backup WAL AES-GCM por streaming, restore por chunks64KiB, integridade/quarentena de todas as contas e remoção de plaintext parcial se falha autenticação.
- UI MFA/recuperação/convite/reset, feedback de reset, reauth inválida preserva sessão, listagem admin de sessões, estados de conta.
- Adaptador operacional readonly para NDJSON externo e monitor de falhas/sync/backup; runbooks de implantação, identidade, incidentes e reconciliação.

## Verificação

`npm test`: 61/61 PASS na execução local final após atraso progressivo; `npm run build`: PASS. Playwright auth isolado desktop PASS, incluindo reautenticação inválida preservando modal/sessão e listagem de sessões. E2E auth móvel390x844 também PASS na revisão independente. Testes cobrem MFA concorrente/replay, desativação com desafio pendente, reset concorrente/finalidade, perda de fator, revogação, expiração absoluta/idle, reauth, migração legada idempotente, backup cifrado/tampering e resolvedor DNS grande/lento/truncado/JSON/redirect. Revisão independente confirmou suíte de 55 testes antes dos cinco negativos finais no Node24.22.1, build da imagem e scan atuais, UI de clientes/tema desktop/mobile (4 testes), capturas sem overflow e smoke de produção readonly/capdrop/512MiB/UID1000: dist200 com CSP, recursos privados401, arquivos sensíveis404 e setup404. Artefato smoke: artifacts/production-smoke.mjs. O revisor complementa execução final atualizada.

`npm audit` completo e `npm audit --omit=dev`: zero vulnerabilidades em23/10/2026. Dependências não mudaram durante finalização. Imagem Node24.22.1 Alpine fixada por digest no Dockerfile; scan de imagem/OS fornecido na revisão em `artifacts/production-image-security.json` (zero HIGH/CRITICAL). Repetir scan da imagem reconstruída antes do corte.

Benchmark sintético local Node24.13.1 (runtime local preexistente, não atualizado): cinco médias hash/verify ~166–173ms por operação, RSS53MiB ao final; não mede pico e não aprova capacidade. O revisor valida build/testes no Node24.22.1 do Docker. Repetir benchmark/carga e retenção no host real, especialmente NAT/VPN, SQL e snapshot/restore.

## Pendências explícitas do gate

Host/domínio/certificados/CA, ACLs e conta dedicada reais, proxy/firewall e spoofing por outro dispositivo, NTP/renovação/disco, responsáveis/RPO/RTO, agendamento/cópia externa de backup/auditoria, alerta efetivamente recebido, carga/retencão esperadas, ensaio operacional de restauração e rotação coordenada de credenciais antigas. O adaptador local não equivale a destino de alerta configurado.

A política limita cinco falhas/15min, com espera assíncrona progressiva de100/200/400/800/1000ms antes da resposta inválida, baseada em contador persistido e fora de transações/slots de hash; retorna429 no teto. Teste determinístico verifica política, persistência entre instâncias do limitador, expiração e teto. Desafio é bearer opaco vinculado à conta/transação/finalidade/versão e Origin, mantido em memória da UI; não tem cookie adicional de binding ao navegador. Não há isolamento por funcionário/dispositivo. Recuperação de fator coloca a conta pendente imediatamente, inclusive se último admin: exige conclusão do recadastro ou recuperação local validada.

As caixas do plano original não comprovam execução operacional: este relatório e resultados dos comandos distinguem código, evidência local e gates externos. [Implantação](../deploy/README.md), [operação](operacao-seguranca.md), [API](api.md).




## Revisão independente final

O agente principal revisou as mudanças do subagente Sol 6.1 medium e executou verificações próprias em 23/10/2026:

- 61/61 testes aprovados no Node 24.22.1 do container, com server/scripts/tests montados somente para leitura. Seis regressões independentes cobrem revogação com desafio pendente, TOTP concorrente, desativação, recuperação, reset concorrente e expiração. A falha de revogação foi reproduzida antes da correção e passou depois.
- E2E de autenticação aprovado em desktop e 390×844; reexecução desktop após inclusão do atraso progressivo aprovada. Clientes, temas e confirmações: quatro testes aprovados, desktop/mobile. Inspeção visual da janela de segurança nos temas claro/escuro sem overflow horizontal. Testes de navegador usam dados sintéticos e Node local 24.13.1, não o servidor real.
- Imagem final reconstruída com sucesso: corz-security-review:local, manifest 22f41064afea8ae64aa182d28f2a7978c31442485be4b44d8cf4f4e4781fa25d. Node 24.22.1, UID 1000, npm ausente no runtime.
- Smoke aprovado na imagem final readonly, cap_drop ALL, no-new-privileges e 512 MiB: interface e CSP, APIs privadas bloqueadas, arquivos sensíveis negados e setup remoto indisponível em produção. resolvedor DNS falso e SQLite em memória.
- Trivy 0.69.3 na imagem final: zero HIGH/CRITICAL em OS e pacotes identificados. npm audit independente: zero em todas as severidades. Isso não equivale a ausência de falhas de lógica nem a pentest externo.
- Benchmark sintético no Node 24.22.1 com 512 MiB/1 CPU: 190/186/183/182/186 ms por operação de senha e RSS final 57 MiB; não mede pico/carga real.
- git diff --check aprovado. Aviso de disputa da porta HMR 24678 apareceu entre fixtures Vite concorrentes, sem falha de teste; HMR não participa da imagem de produção.

Artefatos locais em artifacts/: production-image-security.json, npm-audit-final.json, production-smoke.mjs, review-mobile-dark.png e review-desktop-light.png. A evidência final desta seção substitui contagens intermediárias citadas acima. Nenhum dado real foi usado nos ensaios. O Node global da máquina continua antigo e precisa ser atualizado caso a implantação ocorra fora da imagem Docker fixada.
