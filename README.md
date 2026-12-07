# Corz · Controle da rede

Painel React/Express em português para consultar DNS e gerenciar regras de uma instalação existente do resolvedor DNS. Consultas DNS não equivalem a visitas. O painel não modifica DHCP, firewall nem NTP.

Login próprio com senha e MFA TOTP opcional por conta. Administrador gerencia rede/contas e lê auditoria; leitor da rede consulta **todos os dispositivos**, sem alterar regras. O filtro por dispositivo não isola contas individuais: não forneça esse perfil a funcionários que devam enxergar somente seus próprios dispositivos.

## Empresas e equipamentos

O administrador global cadastra empresas, mantém os equipamentos e convida membros em **Usuários**. O perfil **Leitor da empresa** consulta equipamentos, status e histórico da empresa vinculada. O **Operador da empresa** também pode testar a conexão e executar ações publicadas para o equipamento. A tela de **Equipamentos** lista os equipamentos da empresa selecionada.

O diagnóstico de conexão e o histórico de operações têm estados próprios. Limpeza de conntrack, redirecionamento de portas e DMZ foram validados com adaptadores simulados. A escrita em equipamentos reais depende da homologação do modelo e firmware. Veja [operação de roteadores](docs/operacao-roteadores.md).

## Instalação

Requer Node **24.22.1 ou superior da série 24** e **PostgreSQL 17** (servidor e clientes `psql`/`pg_dump`/`pg_restore`). Nesta entrega o painel roda com **uma única instância ativa**; sincronização e bloqueios ainda usam coordenação em memória. Docker fixa imagem/digest no Dockerfile.

```sh
npm ci
npm run build
npm run db:migrate
```

Prepare configuração a partir de `.env.example`, com caminhos privados fora do código. A URL do PostgreSQL vem de `DATABASE_URL_FILE` (preferida) ou `DATABASE_URL`; o painel inicia somente depois do PostgreSQL estar saudável e da migração aplicada. Produção exige HTTPS no navegador e cookie seguro. TLS verificado é o padrão para PostgreSQL externo e para o resolvedor DNS. As opções explícitas de rede privada estão no guia de implantação. Node deve ser acessível somente ao proxy interno/VPN. Veja [instalação segura](deploy/README.md) e [operações](docs/operacao-seguranca.md).

Primeiro administrador em terminal local privado, com o PostgreSQL vazio e a migração aplicada:

```sh
npm run db:migrate
node --env-file-if-exists=.env scripts/bootstrap-admin.mjs
npm start
```

O banco começa vazio: contas, sessões e histórico do SQLite anterior não são importados. Entregue o convite uma vez por canal verificado. Na tela **Ativar convite**, a pessoa define senha de 15–128 caracteres e entra. Em Segurança, pode ativar MFA confirmando senha e código do autenticador; a confirmação gera dez códigos de recuperação. `/api/setup` não funciona em produção.

Desenvolvimento isolado: `NODE_ENV=development`, `APP_ORIGIN=http://localhost:3080`, `COOKIE_SECURE=false`, `SETUP_TOKEN` aleatório (24+ caracteres), chave MFA de teste e banco PostgreSQL descartável fora do código. `npm run dev` serve somente fontes/ativos permitidos; `production + --dev` é recusado antes de abrir o banco. Nunca use credenciais reais em testes.

## Configuração

| Variável | Contrato |
| --- | --- |
| `APP_ORIGIN` | Origem exata do navegador, HTTPS em produção, sem caminho. |
| `HOST`, `PORT` | Loopback e 3080 por padrão; Compose publica loopback. |
| `COOKIE_SECURE` | Deve corresponder ao HTTPS da origem. |
| `TRUSTED_PROXIES` | IPs explícitos separados por vírgula; vazio não confia em headers encaminhados. |
| `RESOLVER_URL` | URL sem `/control`, certificado válido e redirects proibidos. |
| `RESOLVER_PRIVATE_HTTP` | `true` aceita HTTP em produção somente com IP privado literal (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7) alcançado por VPN. Senha resolvedor DNS e consultas trafegam sem TLS nos trechos de rede local. |
| `RESOLVER_USERNAME`, `RESOLVER_PASSWORD_FILE` | Conta dedicada e arquivo privado da senha; variável direta também é aceita. |
| `MFA_KEY_FILE` | Chave base64 de 32 bytes, separada do PostgreSQL/backups; `MFA_KEY` também é aceita. |
| `DATABASE_URL_FILE`, `DATABASE_URL` | URL do PostgreSQL; o arquivo tem precedência. Mensagens nunca ecoam a URL ou credenciais. Parâmetros de query string que redirecionam o alvo (`host`, `port`, `hostaddr`, `user`, `password`, `dbname`, `service`, `passfile`, `options`) são recusados. |
| `SYNC_INTERVAL_SECONDS`, `RETENTION_DAYS` | Padrões 30 segundos e 90 dias. |
| `BACKUP_DIR`, `BACKUP_KEY_FILE` | Destino externo privado e chave independente de backup. |
| `RESTORE_DATABASE_URL_FILE`, `RESTORE_DATABASE_URL` | Destino descartável e vazio do ensaio de restauração; nunca a origem ou o banco do painel. |
| `RESTORE_SOURCE_URL` | Somente quando o backup vem de outra base; por padrão a origem é o banco do painel. |
| `TEST_DATABASE_URL` | PostgreSQL descartável para testes; nunca o banco do painel. |
| `TEST_BACKUP_SOURCE_URL`, `TEST_BACKUP_DESTINATION_URL` | Bases descartáveis separadas para os testes de backup e restauração. |

Nunca use `VITE_*` para segredos. Instale CA interna nos dispositivos e no Node com `NODE_EXTRA_CA_CERTS`, quando necessário; não desative validação TLS. Em host não loopback, use `sslmode=verify-full` por padrão. O modo privado exige `sslmode=disable` na URL e `DATABASE_PLAINTEXT_HOST` com o hostname exato do banco. Loopback usa `sslmode=disable` por padrão. Para TLS com CA privada, informe `sslrootcert` com o mesmo bundle de CA na URL: o pool Node e as ferramentas `pg_dump`/`pg_restore`/`psql` leem esse mesmo arquivo por `postgresProcessEnv`. No Compose, use `sslrootcert=/run/secrets/postgres_ca` (CA montada read-only). Não dependa da CA padrão do Node nem de `~/.postgresql/root.crt`, que podem divergir entre os clientes, e não desative a verificação.

## Docker e backup

Para subir no EasyPanel como App com PostgreSQL separado, siga o [guia de deploy no EasyPanel](deploy/README.md#easypanel-app-com-postgresql-externo).

O Compose sobe o PostgreSQL 17 com volume próprio, roda a migração one-shot e só então inicia o painel, com UID 1000, código readonly, limites e sem capabilities. O PostgreSQL não publica porta entre containers; em uso local via host, `compose.test.yaml` publica apenas em `127.0.0.1`. O serviço one-shot `postgres-tls` instala CA, certificado e chave (0600, dono `postgres`) num volume exclusivo antes do initdb; o servidor abre TLS e a URL usa `sslmode=verify-full&sslrootcert=/run/secrets/postgres_ca`, com a CA montada read-only no painel e na migração. Defina também `POSTGRES_CA_HOST_FILE`, `POSTGRES_CERT_HOST_FILE` e `POSTGRES_KEY_HOST_FILE` (SAN `DNS:postgres`) antes de `docker compose up -d --build`. Mantenha publicação loopback e exponha somente proxy HTTPS interno. Duas instâncias do painel não são suportadas nesta entrega. Em implantação manual, rode `npm run db:migrate` antes de iniciar o servidor.

```sh
npm run backup
# defina RESTORE_DATABASE_URL_FILE com um PostgreSQL descartável e vazio
node --env-file-if-exists=.env scripts/restore-check.mjs /backup/corz.enc --confirm
```

Backup usa `pg_dump --format=custom` e cifra o dump com AES-256-GCM no envelope `CORZBK01`; o dump é transmitido por pipe e nunca grava texto claro em disco. A restauração autentica o envelope antes de gerar SQL, exige destino explícito, vazio, diferente da origem e do banco do painel (mesmo por alias de loopback, nome resolvido ou quando só o usuário muda), confirma com `--confirm` e usa `pg_restore` + `psql -X`. O check de vazio, a carga e a quarentena rodam na mesma transação com `ON_ERROR_STOP` e trava de sessão: falha intermediária não confirma dados restaurados e não executa `DROP SCHEMA`. Depois do ensaio, **todas as contas ficam pendentes**, sessões/desafios/códigos/limites são apagados e senhas/fatores antigos são invalidados; os demais dados sintéticos são preservados. Reconciliar identidades e revogações com registro externo confiável é obrigatório. Não substitua banco em uso nem use `docker compose down -v` em atualizações.

## Dados e limites

Agrupamento por domínio registrável com `tldts`, datas em `America/Sao_Paulo` e datas personalizadas inclusivas. Busca/paginação SQL e períodos até 366 dias. Respostas resolvedor DNS limitadas progressivamente a 20 MB com timeout. Coleta usa paginação ancorada/checkpoints/sobreposição; rotação ou alterações retroativas podem causar lacunas. A interface mostra cobertura/erros.

Falha do resolvedor DNS preserva leitura do histórico; regras em cache são marcadas desatualizadas. Gravações preservam regras externas e aguardam convergência: HTTP 200 isolado não comprova efeito. Evite edição simultânea na interface nativa. Só regras globais simples são editáveis; retirar uma não remove bloqueios de outras listas.

## Verificação

```sh
npm test
npm run build
npx playwright test --config playwright.security.config.js
npm audit
npm audit --omit=dev
node scripts/benchmark-passwords.mjs
```

Testes usam PostgreSQL real descartável, dados sintéticos e resolvedor DNS simulado em loopback, sem `.env` do painel. `TEST_DATABASE_URL`, `TEST_BACKUP_SOURCE_URL` e `TEST_BACKUP_DESTINATION_URL` precisam apontar a bases dedicadas e distintas; a suíte falha com instrução clara quando faltam. Testes históricos `E2E_LIVE` são opt-in e devem apontar somente a homologação. Código pronto não libera implantação: certificados, firewall, ACLs, alertas recebidos, backup externo e carga esperada devem passar pelo [gate operacional](docs/operacao-seguranca.md).
