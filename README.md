# Corz · Controle da rede

Painel React/Express em português para consultar DNS e gerenciar regras de uma instalação existente do resolvedor DNS. Consultas DNS não equivalem a visitas. O painel não modifica DHCP, firewall nem NTP.

Login próprio com senha e MFA TOTP opcional por conta. Administrador gerencia rede/contas e lê auditoria; leitor da rede consulta **todos os dispositivos**, sem alterar regras. O filtro por dispositivo não isola contas individuais: não forneça esse perfil a funcionários que devam enxergar somente seus próprios dispositivos.

## Instalação

Requer Node **24.22.1 ou superior da série 24** e uma única instância ativa com SQLite privado. `node:sqlite` emite aviso experimental. Docker fixa imagem/digest no Dockerfile.

```sh
npm ci
npm run build
```

Prepare configuração a partir de `.env.example`, com caminhos privados fora do código. Produção exige HTTPS no navegador, cookie seguro e HTTPS validado até o resolvedor DNS (ou túnel autenticado estritamente loopback). Node deve ser acessível somente ao proxy interno/VPN. Veja [instalação segura](deploy/README.md) e [operações](docs/operacao-seguranca.md).

Primeiro administrador em terminal local privado, com `DB_PATH` explícito e sem senha nos argumentos:

```sh
node --env-file-if-exists=.env scripts/bootstrap-admin.mjs
npm start
```

Entregue o convite uma vez por canal verificado. Na tela **Ativar convite**, a pessoa define senha de 15–128 caracteres e entra. Em Segurança, pode ativar MFA confirmando senha e código do autenticador; a confirmação gera dez códigos de recuperação. `/api/setup` não funciona em produção. Contas antigas pré-segurança migram como pendentes; sessões antigas são revogadas. A migração v2 preserva MFA das contas já protegidas e não libera contas pendentes.

Desenvolvimento isolado: `NODE_ENV=development`, `APP_ORIGIN=http://localhost:3080`, `COOKIE_SECURE=false`, `SETUP_TOKEN` aleatório (24+ caracteres), chave MFA de teste e banco temporário fora do código. `npm run dev` serve somente fontes/ativos permitidos; `production + --dev` é recusado antes de abrir o banco. Nunca use credenciais reais em testes.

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
| `MFA_KEY_FILE` | Chave base64 de 32 bytes, separada do SQLite/backups; `MFA_KEY` também é aceita. |
| `DB_PATH` | Caminho privado, padrão `~/.corz-private/corz.sqlite`. |
| `SYNC_INTERVAL_SECONDS`, `RETENTION_DAYS` | Padrões 30 segundos e 90 dias. |
| `BACKUP_DIR`, `BACKUP_KEY_FILE` | Destino externo privado e chave independente de backup. |

Nunca use `VITE_*` para segredos. Instale CA interna nos dispositivos e no Node com `NODE_EXTRA_CA_CERTS`, quando necessário; não desative validação TLS.

## Docker e backup

O Compose sobe somente o painel com volume `/var/lib/corz`, UID 1000, código readonly, limites e sem capabilities. Defina os arquivos de secrets do host antes de `docker compose up -d --build`. Mantenha publicação loopback e exponha somente proxy HTTPS interno. Duas instâncias sobre o SQLite não são suportadas.

```sh
npm run backup
node --env-file-if-exists=.env scripts/restore-check.mjs /backup/corz.enc /isolado/corz.sqlite
```

Backup usa API SQLite, inclui WAL confirmado e cifra AES-256-GCM. Restauração verifica integridade e deixa **todas as contas pendentes**, apaga sessões/desafios/códigos e invalida senhas/fatores antigos. Reconciliar identidades e revogações com registro externo confiável é obrigatório. Não substitua banco em uso nem use `docker compose down -v` em atualizações.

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

Testes de segurança usam SQLite temporário, dados sintéticos e resolvedor DNS simulado em loopback, sem `.env`. Testes históricos `E2E_LIVE` são opt-in e devem apontar somente a homologação. Código pronto não libera implantação: certificados, firewall, ACLs, alertas recebidos, backup externo e carga esperada devem passar pelo [gate operacional](docs/operacao-seguranca.md).
