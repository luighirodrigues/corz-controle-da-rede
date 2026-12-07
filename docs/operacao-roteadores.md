# Operação de roteadores, homologação e limites

> Estado atual de produção: nenhum adaptador real de escrita está habilitado. Equipamentos sem verificação em bancada publicam `availableActions: []` e não executam mutações remotas.

## 1. Configuração, migrações e limites de confiança

- **Migrações obrigatórias**: execute `npm run db:migrate` antes de iniciar o painel; o servidor exige `001-initial.sql`, `002-auth-credentials-at.sql`, `003-companies-and-routers.sql` e `004-router-operations.sql`.
- **Variáveis de ambiente** (ver [.env.example](../.env.example)):
  - `ROUTER_CREDENTIAL_KEY_FILE` (ou `ROUTER_CREDENTIAL_KEY`): chave AES-256 base64 de 32 bytes externa ao PostgreSQL e aos backups para cifrar credenciais em `router_credentials` (`ciphertext`, `secret_ref`, `key_version`). Não há fallback para `MFA_KEY`.
  - `ROUTER_MANAGEMENT_CIDRS`: lista separada por vírgula de CIDRs permitidos para `managementHost` (padrão vazio nega tudo, fail-closed; faixas especiais como loopback, link-local e multicast são sempre rejeitadas).
  - `ROUTER_CONNECT_TIMEOUT_MS`: tempo limite finito em milissegundos para conexão e sondagem (500 a 30000; padrão 5000).
  - `ROUTER_HTTPS_TRUST_PROFILES_FILE` / `ROUTER_HTTPS_TRUST_PROFILES`: perfis TLS nomeados com CA PEM ou pin SHA-256 para equipamentos HTTPS (proibido `rejectUnauthorized: false`).
  - `ROUTER_COMPANY_ROUTES`: mapa JSON `{ "<companyId>": { "routeId": "...", "cidrs": [...] } }` exigido quando duas empresas distintas utilizam o mesmo IP de gerenciamento em rotas separadas.
- **Limites operacionais**:
  - Endereços de gerenciamento exigem IP literal IPv4 ou IPv6 (sem resolução DNS, redirecionamentos HTTP ou proxy).
  - Nenhuma entrada de usuário ou variável de produção habilita adaptadores simulados.

## 2. Separação entre conexão, diagnóstico, ação e verificação

- **Teste de conexão (`connectionStatus`)**: valida alcance pela rede de gerenciamento configurada, identidade do equipamento (impressão digital SSH `SHA256:<base64>` ou perfil de confiança HTTPS), credenciais, modelo e firmware, além de conferir redes LAN e alvos WAN quando suportado pela leitura. Alterar host, porta, transporte, usuário, credencial, impressão digital SSH, perfil HTTPS, LAN ou WAN incrementa `configVersion` e invalida o teste anterior (`connectionStatus = 'untested'`).
  - Estados possíveis: `untested`, `valid`, `no_route`, `identity_mismatch`, `auth_failed`, `unsupported_version`, `timeout` e `error`. Credenciais, perfis internos e diagnósticos remotos brutos nunca retornam nas APIs HTTP nem são gravados sem sanitização.
- **Execução de operação (`status`)**: registra e autoriza a tentativa em `router_operations` antes de conectar ao equipamento, usando `configVersion` validada e chave de idempotência fornecida pelo cliente.
  - `running`: tentativa reservada e em andamento; bloqueia novas operações e alterações cadastrais/teste de conexão do equipamento (`409`).
  - `confirmed`: execução realizada e **confirmada por leitura positiva posterior** no equipamento.
  - `failed`: falha antes do envio (sem rota, identidade divergente, autenticação, conflito de regra/DMZ ou divergência de LAN/WAN). Não altera o equipamento e não bloqueia novas tentativas.
  - `inconclusive`: falha ou tempo limite após início do envio, ou verificação positiva ausente/inconclusiva. **Mantém o bloqueio de novas ações** no roteador até resolução administrativa explícita.

## 3. Pendências de hardware e por que a produção mantém `availableActions: []`

No **Huawei eKit AR280** (`V600R025C10SPC200B833`), o levantamento inicial registrou apenas viabilidade de consultas via SSH/MDCLI (ver [RESUMO.md](../RESUMO.md)). **Ainda não foram comprovados em bancada física**:
- Se o canal SSH `exec` com `"display version"` responde diretamente no AR280 ou se o equipamento exige sessão `shell` interativa no MDCLI;
- O esquema JSON exato retornado pelo AR280 `V600R025C10SPC200B833` e o comando real para descoberta automática de interfaces/sub-redes `lanNetworks` e `wanTargets`;
- Comandos de escrita, persistência pós-reinício e reversão para `conntrack_clear`, `port_forward` e `dmz` no Huawei AR280 e no MikroTik RouterOS (transporte HTTPS/REST).

Por segurança operacional:
- Nenhuma operação real de hardware é declarada como comprovada sem evidência de bancada.
- Nenhum comando de escrita não validado em bancada é incluído ou habilitado por padrão; `supportedActions()` permanece `[]` em produção.
- Cada ação só deve ser publicada em `availableActions` após homologação completa em equipamento de bancada.

## 4. Topologia de NAT, pré-requisitos e diferenças de resultado

```text
Internet / Operadora (CGNAT ou roteador da operadora)
   │
   ▼
WAN do roteador gerenciado (ex.: interface ou IP público/privado em wanTargets)
   │
   ▼
Roteador gerenciado (LANs em lanNetworks, ex.: 192.168.112.0/24)
   │
   ▼
Host interno (internalIp dentro de lanNetworks)
```

- **Pré-requisitos de NAT (`port_forward` e `dmz`)**: o administrador deve cadastrar `lanNetworks` (CIDRs válidos) e `wanTargets` (identificadores de interface ou IP administrados). Sem esses campos, ou quando a leitura do equipamento diverge do cadastro, a ação é bloqueada (`409` ou `failed` pré-envio).
- **Conntrack (`conntrack_clear`)**: limpa entradas ativas da tabela de rastreamento de conexões (derruba sessões NAT/estabelecidas em andamento). Mesmo após limpeza bem-sucedida, novas conexões podem reaparecer imediatamente; por isso, na reconciliação pós-queda (`reconcileInterrupted`), tabela vazia nunca é tratada como prova de execução.
- **Redirecionamento de porta (`port_forward`)**: exige `protocol` (`tcp` ou `udp`), `externalPort` (`1..65535`), `internalIp` dentro de `lanNetworks`, `internalPort` (`1..65535`) e `wan` autorizada (inferida apenas quando houver exatamente uma entrada em `wanTargets`). Conflitos com regras existentes impedem o envio (`failed`).
- **DMZ (`dmz`)**: exige `internalIp` dentro de `lanNetworks` e `wan` autorizada. Antes de alterar, o estado anterior estruturado de DMZ é registrado em `previous_state` para suporte à reversão. DMZ ativa conflitante na mesma WAN impede o envio (`failed`).
- **NAT da operadora / topologia externa**: uma operação `confirmed` prova apenas que a regra ou DMZ foi aplicada e verificada no roteador gerenciado. Falha de acesso externo causada por CGNAT, firewall da operadora ou roteador upstream sem encaminhamento não torna a regra do roteador incorreta; valide a topologia antes de repetir alterações.

## 5. Reconciliação após reinício e resolução administrativa

- Na inicialização, `reconcileInterrupted()` inspeciona linhas `running` usando `FOR UPDATE SKIP LOCKED` e o mesmo lock consultivo do PostgreSQL usado pelo executor. O lock distingue tentativas órfãs de operações ativas em outros processos. A reconciliação verifica o estado por leitura e preserva o bloqueio de tentativas inconclusivas.
- Tentativas órfãs de `conntrack_clear` tornam-se sempre `inconclusive`.
- Tentativas órfãs de `port_forward` e `dmz` só passam a `confirmed` se uma leitura somente-leitura comprovar positivamente a regra/DMZ exatamente solicitada; caso contrário permanecem `inconclusive`.
- Uma operação `inconclusive` exige verificação manual fora do painel e resolução por administrador global com autenticação recente (`POST /api/operations/:operationId/resolve` ou a rota com escopo `POST /api/companies/:companyId/routers/:routerId/operations/:operationId/resolve`, com `{ reason }`), preservando `status: 'inconclusive'` no histórico e liberando novas operações no equipamento.

## 6. Checklist de homologação e reversão em bancada

Antes de habilitar qualquer ação de escrita para um modelo/firmware:

1. **Preparação**: validar acesso na rede de gerenciamento, identidade SSH/HTTPS, hora NTP do equipamento e backup da configuração atual fora do painel.
2. **Teste de leitura**: executar `connection-test` e confirmar correspondência exata de modelo, firmware, `lanNetworks` e `wanTargets`.
3. **Redirecionamento de porta**: aplicar uma regra controlada de teste, verificar presença e precedência na tabela do equipamento, validar tráfego a partir de origem externa autorizada e remover a regra ao concluir, confirmando preservação das demais regras.
4. **DMZ**: registrar o estado anterior (`previous_state`), aplicar DMZ para IP de teste, confirmar destino/precedência e restaurar exatamente o estado anterior registrado, verificando conectividade normal.
5. **Limpeza de conntrack**: validar que a consulta de sessão antes/depois remove as entradas observadas sem afetar configurações persistentes do equipamento.
6. **Reversão imediata**: caso ocorra resultado `inconclusive` ou comportamento inesperado em bancada, interromper novas execuções no painel (o bloqueio já fica ativo), restaurar o estado anterior registrado (`previous_state` no caso de DMZ) ou remover manualmente a regra de teste no equipamento e só então registrar a resolução administrativa.
