# Operação de roteadores, homologação e limites

> As ações de escrita iniciam desabilitadas em produção. As liberações temporárias de conntrack e de NAT são reservadas a instâncias internas de testes com um IP de bancada configurado.

## 1. Configuração, migrações e limites de confiança

- **Migrações obrigatórias**: execute `npm run db:migrate` antes de iniciar o painel; o servidor exige `001-initial.sql`, `002-auth-credentials-at.sql`, `003-companies-and-routers.sql`, `004-router-operations.sql`, `005-router-diagnostics.sql` e `006-router-operation-removals.sql`. A migração `005-router-diagnostics.sql` adiciona as colunas opcionais `observed_model` e `observed_identity` em `routers`, preservando registros existentes. A migração `006-router-operation-removals.sql` amplia o `CHECK` de `router_operations.type` para aceitar `port_forward_remove` e `dmz_remove`, sem alterar nem apagar nenhuma operação já registrada.
- **Variáveis de ambiente** (ver [.env.example](../.env.example)):
  - `ROUTER_CREDENTIAL_KEY_FILE` (ou `ROUTER_CREDENTIAL_KEY`): chave AES-256 base64 de 32 bytes externa ao PostgreSQL e aos backups para cifrar credenciais em `router_credentials` (`ciphertext`, `secret_ref`, `key_version`). Não há fallback para `MFA_KEY`.
  - `ROUTER_MANAGEMENT_CIDRS`: lista separada por vírgula de CIDRs permitidos para `managementHost` (padrão vazio nega tudo, fail-closed; faixas especiais como loopback, link-local e multicast são sempre rejeitadas).
  - `ROUTER_CONNECT_TIMEOUT_MS`: tempo limite finito em milissegundos para conexão e sondagem (500 a 30000; padrão 5000).
  - `ROUTER_HTTPS_TRUST_PROFILES_FILE` / `ROUTER_HTTPS_TRUST_PROFILES`: perfis TLS nomeados com CA PEM (`caPem` / `caFile`) e/ou pin SHA-256 (`sha256Pins` no formato `SHA256:<base64>` sobre o certificado DER), `minVersion` (`TLSv1.2` ou `TLSv1.3`) e `serverName` opcional (proibido `rejectUnauthorized: false`; mesmo usando apenas pin, a validação de cadeia confiável permanece ativa).
    - **Uso de `serverName` como identidade TLS explícita**: quando informado no perfil, `serverName` é enviado como SNI para nomes DNS (omitido para IP literal por compatibilidade com `DEP0123`) e sobrepõe o `managementHost` na verificação de identidade/SAN do certificado (`tls.checkServerIdentity`). Caso um perfil com `serverName` compartilhado seja reutilizado em múltiplos equipamentos, qualquer roteador que apresente certificado válido para esse `serverName` satisfará a checagem de nome; recomenda-se emitir **CA própria + SAN com o IP de gerenciamento de cada roteador** ou configurar **pin SHA-256 individual por equipamento** quando um nome compartilhado for necessário.
  - `ROUTER_COMPANY_ROUTES`: mapa JSON `{ "<companyId>": { "routeId": "...", "cidrs": [...] } }` exigido quando duas empresas distintas utilizam o mesmo IP de gerenciamento em rotas separadas.
  - `ROUTER_MIKROTIK_BENCH_HOST`: variável exclusiva para desenvolvimento e testes isolados (`NODE_ENV=development` ou `NODE_ENV=test`), vazia (`null`) por padrão e **rejeitada na inicialização em `NODE_ENV=production`**. Exige IP literal não proibido contido em `ROUTER_MANAGEMENT_CIDRS` e é repassada somente ao adaptador `mikrotik:https` (o slot `mikrotik:ssh` permanece sem transporte HTTPS e sem suporte a escrita). Mesmo com `ROUTER_MIKROTIK_BENCH_HOST` definido, a qualificação exige correspondência exata de IP, modelo cadastrado e observado, firmware, canal e topologia completa.
  - `ROUTER_MIKROTIK_CONNTRACK_BENCH_HOST`: liberação temporária apenas de `conntrack_clear` para um IP literal em `ROUTER_MANAGEMENT_CIDRS`, inclusive em uma instância de testes executada com `NODE_ENV=production`. Exige HTTPS validado e o perfil exato `RB750Gr3` com RouterOS `7.24.7 (long-term)`. Aplique a variável e rode **Testar conexão** para atualizar as ações do equipamento. Remova a variável e reaplique a configuração ao terminar.
  - `ROUTER_MIKROTIK_NAT_BENCH_HOST`: liberação temporária de `port_forward`, `dmz` e `conntrack_clear` para um IP literal em `ROUTER_MANAGEMENT_CIDRS`, inclusive em uma instância de testes executada com `NODE_ENV=production`. Mantém as mesmas exigências de HTTPS validado, perfil exato `RB750Gr3` com RouterOS `7.24.7 (long-term)` e topologia completa com `lanNetworks` e `wanTargets` compatíveis. Não pode ser combinada com `ROUTER_MIKROTIK_BENCH_HOST`. Quando `ROUTER_MIKROTIK_CONNTRACK_BENCH_HOST` usa o mesmo IP, a liberação de NAT prevalece. Aplique a variável e rode **Testar conexão** para atualizar as ações. Remova a variável e reaplique a configuração ao terminar.
- **Limites operacionais e gate de origem**:
  - Endereços de gerenciamento exigem IP literal IPv4 ou IPv6 (sem resolução DNS, redirecionamentos HTTP ou proxy de ambiente; `createMikrotikRestClient` valida IP literal e porta `1..65535` antes de abrir requisição, sem fallback implícito para `localhost` ou porta padrão).
  - Credenciais `Basic` no REST HTTPS são anexadas e enviadas somente após handshake TLS autenticado (`socket.encrypted && socket.authorized`), sem seguir redirecionamentos `3xx` e com limite de corpo de `1 MiB`.
  - Toda mutação na API HTTP exige sessão válida, proteção CSRF, checagem estrita de `Origin` contra `APP_ORIGIN`, isolamento por empresa (`company_id` + `router_id`, retornando `404` fora do escopo e `403` para `viewer`), e autenticação recente (`requireStrong`) para alterações cadastrais, execução de operações e resolução de pendências.
  - O inventário não permite habilitar adaptadores simulados nem publicar ações de escrita. Os testes temporários de conntrack e de NAT exigem configuração explícita no serviço.

## 2. Separação entre conexão, diagnóstico, ação e verificação

- **Teste de conexão (`connectionStatus`)**: valida alcance pela rede de gerenciamento configurada, identidade do equipamento (impressão digital SSH `SHA256:<base64>` ou perfil de confiança HTTPS), credenciais, modelo e firmware, além de conferir redes LAN e alvos WAN quando suportado pela leitura. Alterar host, porta, transporte, usuário, credencial, impressão digital SSH, perfil HTTPS, LAN ou WAN incrementa `configVersion` e invalida o teste anterior (`connectionStatus = 'untested'`).
  - Estados possíveis: `untested`, `valid`, `no_route`, `identity_mismatch`, `auth_failed`, `unsupported_version`, `timeout` e `error`. Credenciais, perfis internos e diagnósticos remotos brutos nunca retornam nas APIs HTTP nem são gravados sem sanitização.
- **Execução de operação (`status`)**: registra e autoriza a tentativa em `router_operations` antes de conectar ao equipamento, usando `configVersion` validada e chave de idempotência fornecida pelo cliente.
  - `running`: tentativa reservada e em andamento; bloqueia novas operações e alterações cadastrais/teste de conexão do equipamento (`409`).
  - `confirmed`: execução realizada e **confirmada por leitura positiva posterior** no equipamento.
  - `failed`: falha antes do envio (sem rota, identidade divergente, autenticação, conflito de regra/DMZ ou divergência de LAN/WAN) ou operação órfã que não chegou a gravar `dispatched_at` (ver 5). Não altera o equipamento e não bloqueia novas tentativas.
  - `inconclusive`: falha ou tempo limite após início do envio, ou verificação positiva ausente/inconclusiva. **Mantém o bloqueio de novas ações** no roteador até resolução administrativa explícita.

## 3. Bancada direta, aceite pelo painel e identificação pelo código observado

### 3.1 Diferença entre bancada direta e aceite pelo painel

- **Validação em bancada direta**: confirma comportamento da API REST/HTTPS no dispositivo real (leitura de `/rest/system/resource`, `/rest/system/routerboard`, `/rest/system/identity`, remoção individual de entradas no conntrack e tráfego TCP/UDP de encaminhamento/DMZ), mas não comprova o fluxo ponta a ponta do painel (persistência em PostgreSQL, locks, idempotência, reconciliação e bloqueio pré-envio).
- **Aceite pelo painel**: exige executar `connection-test` e as operações pelo painel/API do servidor em instância isolada não produtiva, validando guarda de perfil (`expectedProfile`), proteção pré-envio antes de `dispatched_at`, confirmação por leitura positiva posterior (`verify()`), persistência pós-reinício, reversão ao estado anterior e isolamento RBAC entre empresas.
- A configuração padrão de produção mantém `availableActions: []` no MikroTik e no Huawei AR280 até o aceite completo pelo painel.

### 3.2 Identificação pelo código observado, chave exata e matriz de qualificação

No **MikroTik RouterOS 7.24.x (`mikrotik:https`)**:
- `/rest/system/resource` fornece `platform` (esperado `"MikroTik"`), `version` (ex.: `"7.24.7 (long-term)"`) e o nome comercial `board-name` (ex.: `"hEX"`).
- `/rest/system/routerboard` fornece o código real de hardware `model` (ex.: `"RB750Gr3"`), e `/rest/system/identity` fornece `name`.
- O painel persiste `observed_model` e `observed_identity` de forma sanitizada e somente leitura na API HTTP (`POST`/`PATCH` rejeitam esses campos na entrada; alterações cadastrais relevantes os limpam junto do status de conexão), mantendo o `model` cadastrado e o `observedModel` em campos distintos.
- **Diagnóstico (`connection-test`)**: aceita a linha `7.24.x` sem sufixo prerelease para leitura; versões fora da linha retornam `unsupported_version` preservando o `firmware` detectado; ausência de `platform: "MikroTik"` ou divergência/ausência de `routerboard.model` retorna `identity_mismatch`.
- **Chave exata de escrita na bancada**: `supportedActions` libera ações apenas quando **todos** os critérios coincidem simultaneamente:
  1. `ROUTER_MIKROTIK_BENCH_HOST` igual ao `managementHost` canônico em `development` ou `test`. Em qualquer modo de execução, use `ROUTER_MIKROTIK_NAT_BENCH_HOST` para testar as três ações ou `ROUTER_MIKROTIK_CONNTRACK_BENCH_HOST` para testar somente `conntrack_clear`;
  2. `model` cadastrado **e** `observedModel` iguais ao código exato `"RB750Gr3"` (o apelido comercial `"hEX"` nunca autoriza escrita);
  3. Versão exata `"7.24.7"` e canal `"long-term"` sem prerelease;
  4. Para `port_forward` e `dmz`, diagnóstico fresh com `lanNetworks` IPv4 (excluindo `/32` e faixas proibidas) e `wanTargets` (excluindo o IP de gerenciamento e interfaces inativas/loopback) não vazios e compatíveis com o cadastro; sem `observedState` fresh, `supportedActions` intersecta apenas as ações persistidas em `availableActions` e nunca restaura NAT a partir de array vazio ou `conntrack_clear` isolado.

### 3.3 Pendências para liberar ações em produção

No **Huawei eKit AR280** (`V600R025C10SPC200B833`), o levantamento inicial registrou apenas viabilidade de consultas via SSH/MDCLI (ver [RESUMO.md](../RESUMO.md)). **Ainda não foram comprovados em bancada física**:
- Se o canal SSH `exec` com `"display version"` responde diretamente no AR280 ou se o equipamento exige sessão `shell` interativa no MDCLI;
- O esquema JSON exato retornado pelo AR280 `V600R025C10SPC200B833` e o comando real para descoberta automática de interfaces/sub-redes `lanNetworks` e `wanTargets`;
- Comandos de escrita, persistência pós-reinício e reversão para `conntrack_clear`, `port_forward` e `dmz` no Huawei AR280.

No **MikroTik RouterOS** (`RB750Gr3`, `7.24.7 (long-term)`), as três ações já foram homologadas pelo painel em bancada (ver 3.4). O isolamento RBAC entre empresas e a reconciliação após queda do servidor no meio de uma operação foram comprovados no hEX real em 08/12/2026, com uma instância local do painel (`NODE_ENV=production`, PostgreSQL próprio) apontando para a RB (ver 3.4). Ainda faltam ou ficam como pendência:
- Homologação do desfazer no equipamento real: as operações `port_forward_remove` e `dmz_remove` (ver 4) e a leitura das regras ativas existem e foram exercitadas apenas por testes automatizados e simulador de RouterOS. Ainda **não foram homologadas no hEX real**; até isso ser feito pelo painel na bancada, não as considere comprovadas. A restauração do estado anterior a partir de `previous_state` (que hoje guarda o retrato do que foi removido) continua não existindo como ação.
- Tentativas negadas (`403`/`404`) não geram linha em `security_audit`: hoje só aparecem nos logs de acesso.
- A reconciliação roda apenas na inicialização do servidor. Uma operação cujo lock consultivo ficasse preso por uma sessão PostgreSQL "zumbi" continuaria `running` até o próximo reinício (risco teórico, não observado).

Por segurança operacional:
- Nenhuma operação real de hardware é declarada como comprovada sem evidência de bancada e aceite pelo painel.
- `supportedActions()` inicia com `[]` em produção. Para homologar pelo painel em uma instância interna de testes, use a liberação temporária de conntrack ou de NAT.
- A publicação permanente de cada ação em `availableActions` exige homologação completa em equipamento de bancada e atualização explícita da matriz de versões aprovadas.

### 3.4 Evidência de aceite pelo painel: MikroTik hEX RB750Gr3 (08/12/2026)

**Ambiente**:
- **Painel**: instância interna de testes (EasyPanel) com `NODE_ENV=production` e `ROUTER_MIKROTIK_NAT_BENCH_HOST` apontando para a bancada.
- **Equipamento**: `RB750Gr3` ("hEX") com RouterOS `7.24.7 (long-term)`.
  - WAN `ether2` = `192.168.99.38/24`, endereço recebido por DHCP.
  - LAN `bridge1` = `10.10.10.0/24`.
  - NAT original: somente `masquerade` de `10.10.10.0/24`. Sem regras de filtro.
- **Cadastro**: LAN `10.10.10.0/24`, WAN `ether2`, gerência `192.168.99.38:443` (HTTPS).
- **Host interno**: `10.10.10.253`, com ouvintes TCP 8080 e UDP 9000.
- **Origem dos testes de tráfego**: um computador fora da LAN, acessando pela WAN.

| Teste pelo painel | Resultado |
|---|---|
| `conntrack_clear` | **Não reproduzido como `confirmed`.** Em testes posteriores, 4 de 4 execuções reais terminaram `inconclusive` (`verification_failed`), uma delas com `clearedCount=17`: a chave da conexão não tinha as portas. Corrigido (ver abaixo); depois da correção, 3 de 4 limpezas reais terminaram `verified: true` e a outra levou à regra dos contadores |
| `port_forward` TCP 18080 → `10.10.10.253:8080` | `confirmed`; tráfego externo chega ao host |
| `port_forward` UDP 19000 → `10.10.10.253:9000` | `confirmed`; tráfego externo chega ao host |
| `dmz` → `10.10.10.253` | `confirmed`; TCP 8080 e UDP 9000 chegam ao host; **Testar conexão** continua `valid` com a DMZ ativa |
| Redirecionamento + DMZ juntos | Ordem no equipamento: `pf`, `dmz-mgmt-exclude` (TCP 443), `dmz`. A leitura do painel informa `dmzPrecedence: specific_first`; a porta 18080 segue o redirecionamento e as demais seguem a DMZ |
| Reinício do equipamento com as regras ativas | NAT idêntico após o boot (mesmos `.id` e ordem); tráfego e **Testar conexão** continuam OK; o painel reconhece o redirecionamento como `managed` e a DMZ sem conflito |
| `port_forward` na porta de gerência (443) | Recusado antes do envio (`RULE_CONFLICT`). Comprovado apenas por teste automatizado, não no equipamento |
| Isolamento RBAC entre empresas (08/12/2026) | 43 de 43 verificações, nenhuma escrita indevida no equipamento (detalhes abaixo) |
| Reconciliação após queda do servidor com `SIGKILL` (08/12/2026) | 3 execuções de cada caso, todas conforme o esperado (detalhes abaixo) |

**Falha encontrada e corrigida durante a homologação**:
- **Sintoma**: a primeira DMZ pelo painel não criou a exceção da porta de gerência e passou a encaminhar também a TCP 443 para o host interno. O painel perdeu o acesso ao roteador e a operação ficou `inconclusive`.
- **Causa**: `adapter.open()` não repassava `managementHost`/`managementPort` do alvo às operações. Sem regras de filtro que expusessem a gerência, nada indicava a porta a proteger.
- **Correção**: commit `c57d5d4`, coberto por testes no adaptador e nas operações.
- **Recuperação**: regras `corz-panel:` removidas por SSH a partir da LAN; operação resolvida por administrador global.

**`conntrack_clear`: por que não confirmava e o que foi corrigido (RouterOS 7.24.7)**:
- **Causa**: a REST devolve endereço e porta em campos separados (`src-address` + `src-port`, `dst-address` + `dst-port`, `reply-src-address` + `reply-src-port`, `reply-dst-address` + `reply-dst-port`) e a chave só usava protocolo e endereços. Qualquer conexão nova entre os mesmos IPs (a própria leitura do painel à RB, um Winbox reconectado, um broadcast UDP recorrente) contava como "ainda presente".
- **Correção**: a tupla passa a ter protocolo, os quatro endereços e as quatro portas (porta ausente, como no ICMP, vale vazio). O verify só considera uma entrada "ainda presente" quando existe agora uma entrada com o **mesmo `.id`**, a **mesma tupla completa** e **nenhum contador de pacotes ou bytes menor** que o do snapshot. Conexão nova com `.id` diferente é legítima, mesmo com a mesma tupla. O `execute` usa a mesma regra antes de cada `DELETE`.
- **Por que os contadores**: no equipamento real o RouterOS recriou conexões apagadas reaproveitando o `.id` (broadcast UDP `*11A`: 448 → 2 pacotes e 108416 → 484 bytes; sessão TCP da LAN `*1E7`: 27 → 1 pacote e `timeout` de 23h59m → 4m56s). Contador só cresce numa entrada viva, então contador menor prova que a original foi destruída. Contadores iguais, maiores, ausentes ou ilegíveis não provam nada: a entrada continua "ainda presente" e a operação fica `inconclusive`. O erro possível é um falso "ainda presente", nunca uma confirmação sem limpeza.
- **Sessão do painel fora do snapshot**: conexões TCP com destino `managementHost:managementPort` (a sessão do próprio painel com a gerência) não entram no snapshot nem são apagadas. Apagá-la não limpa nada útil e fazia o verify "ver" a conexão que o painel reabre a cada leitura (o painel abre uma conexão HTTPS por requisição). Outro cliente que use o mesmo serviço de gerência também fica de fora; Winbox e demais sessões continuam sendo derrubadas.
- **Mantido**: a reconciliação nunca confirma `conntrack_clear`; `.id` reciclado para outra tupla nunca é apagado; entrada sem `.id` ou tupla válida falha antes do envio; `404` no `DELETE` é tolerado; ACK sem efeito termina `inconclusive`.
- **Validação real (08/12/2026, adaptador do painel contra a RB, 4 limpezas)**: as duas primeiras rodaram sem a regra dos contadores em vigor: a 1ª terminou `verified: false` só por `*11A`; a 2ª terminou `verified: true` sem precisar dela. A 3ª e a 4ª, com a versão final, terminaram `verified: true`; na 4ª, `*1E7` voltou com o mesmo `.id` e foi corretamente tratada como conexão nova. `clearedCount` foi 5, 5, 5 e 6 (da 1ª à 4ª); na 2ª um `DELETE` devolveu `404` porque a entrada expirou antes, caso tolerado. Em todas, as 11 conexões do painel com a gerência ficaram fora do snapshot.
- **`*A4`, `*A5` e `*A6` da bateria anterior**: `*A5` era uma conexão HTTPS do próprio painel com a RB (`172.32.1.15` → `192.168.99.38:443`, estado `close`); `*A4` e `*A6` eram sessões TCP/443 do host da LAN `10.10.10.253` para a internet (`172.172.255.218` e `152.236.18.37`, `srcnat`) que continuaram trafegando. Os `DELETE` foram aceitos e as conexões voltaram na hora com o mesmo `.id` e a mesma tupla, o mesmo comportamento medido depois com contadores (acima). Os contadores não foram registrados naquela bateria, então a identidade é inferida.

**Isolamento RBAC entre empresas (08/12/2026, hEX real)**: instância local do painel (`NODE_ENV=production`, PostgreSQL próprio) apontando para a RB, com usuários das empresas A (dona da RB) e B, admin global, operador, leitor e `viewer` global sem empresa. 43 de 43 verificações:
- Operador ou leitor da B: listagem, histórico, teste de conexão, execução e resolução do roteador da A dão `404`. A rota cruzada `/companies/B/...` com o roteador da A dá `404` até para o admin global.
- Leitor da A: listagem e histórico `200`; teste de conexão, execução e resolução `403`. `viewer` global: `403`. Sem sessão: `401`.
- Sem CSRF, com `Origin` errada ou sem `Origin`: `403`.
- Operador da A executa (`201 confirmed`, autor no histórico e na auditoria). Só o admin global resolve pendência (`200`); justificativa ausente ou curta dá `400`.
- Em todas as tentativas negadas: NAT da RB inalterado, nenhuma linha de operação nova e zero conexões do painel com a RB (contadas por proxy).

**Reconciliação após `SIGKILL` (08/12/2026, hEX real, 3 execuções de cada caso)**:
- Queda depois da regra chegar na RB: após reiniciar, `confirmed`, `reconciled=true` e uma única regra.
- Queda depois de `dispatched_at` e antes da escrita: `inconclusive/interrupted`; novas operações dão `409`; resolução por admin global dá `200`; o histórico preserva `inconclusive`; nova resolução dá `409`; depois disso a operação nova confirma.
- `conntrack_clear` interrompida: sempre `inconclusive`.
- Queda antes de `dispatched_at`: virava `inconclusive` e bloqueava o roteador sem necessidade. Corrigido: passa a `failed` com `interrupted_before_send` (ver 5).

**Observações para quem for operar**:
- **Porta 443 do host em DMZ**: a exceção de gerência criada com a DMZ vale para toda TCP 443 que entra pela WAN (`in-interface=ether2`, sem `dst-address`). O host em DMZ não recebe a porta 443 vinda da internet.
- **IP da WAN**: a WAN da bancada recebe IP por DHCP. Se o endereço mudar, o painel perde o acesso ao equipamento. Reserve o IP no servidor DHCP ou use IP fixo.
- **Limpeza da bancada**: ao fim dos testes, as regras `corz-panel:` foram removidas na ordem DMZ → exceção de gerência → redirecionamento, e o NAT voltou a ter somente o `masquerade`.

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
- **Conntrack (`conntrack_clear`)**: limpa entradas ativas da tabela de rastreamento de conexões (derruba sessões NAT/estabelecidas em andamento, como Winbox), exceto a sessão do painel com a gerência do roteador (TCP para `managementHost:managementPort`). Mesmo após limpeza bem-sucedida, novas conexões podem reaparecer imediatamente; por isso, na reconciliação pós-queda (`reconcileInterrupted`), tabela vazia nunca é tratada como prova de execução.
- **Redirecionamento de porta (`port_forward`)**: exige `protocol` (`tcp` ou `udp`), `externalPort` (`1..65535`), `internalIp` dentro de `lanNetworks`, `internalPort` (`1..65535`) e `wan` autorizada (inferida apenas quando houver exatamente uma entrada em `wanTargets`). Conflitos com regras existentes impedem o envio (`failed`).
- **DMZ (`dmz`)**: exige `internalIp` dentro de `lanNetworks` e `wan` autorizada. Antes de alterar, o estado anterior estruturado de DMZ é registrado em `previous_state` para suporte à reversão. DMZ ativa conflitante na mesma WAN impede o envio (`failed`).
- **Desfazer redirecionamento (`port_forward_remove`)**: exige exatamente os parâmetros do redirecionamento criado (`protocol`, `externalPort`, `internalIp`, `internalPort`) e `wan` sempre explícita (não é inferida). Só remove a regra **exata** criada pelo painel: comentário `corz-panel:pf:v1;...` e todos os campos coincidindo com a marca, regra habilitada, válida, estática e única. Uma regra idêntica criada à mão (sem a marca), com a marca porém campos alterados, desabilitada ou duplicada nunca é removida.
- **Desativar DMZ (`dmz_remove`)**: exige `internalIp` e `wan` explícita da DMZ criada pelo painel (`corz-panel:dmz:v1;...`). A **ordem é obrigatória**: primeiro a regra de DMZ é removida e só depois as exceções de gerência (`corz-panel:dmz-mgmt-exclude:v1;...`) dessa WAN criadas pelo painel. Assim, uma interrupção no meio nunca deixa a DMZ ativa sem a exceção da porta de gerência (no pior caso restam exceções inofensivas, que mantêm a operação `inconclusive`). Se outra DMZ ativa que alcance a mesma WAN existir, a operação falha antes do envio; se ela surgir durante a execução, as exceções são mantidas e a verificação não confirma.
- **Fluxo comum das remoções**: mesma reserva, idempotência, travas, bloqueio por operação `running` ou `inconclusive` pendente, CSRF/`Origin` e reautenticação recente das demais ações. Antes do envio, o adaptador relê a regra exata; se ela não existe mais (ou foi alterada fora do painel) a operação termina `failed` com `rule_not_found`, **sem `dispatched_at`**. O `.id` do RouterOS é volátil, então a regra é localizada de novo por comentário e campos imediatamente antes do `DELETE`, e um `.id` reaproveitado por outra regra nunca é removido. O retrato do que foi removido fica em `previous_state` (`kind`, `wan`, parâmetros, comentário e, na DMZ, as exceções de gerência) e a verificação exige leitura positiva de que a regra (e as exceções) sumiram: um ACK sem efeito termina `inconclusive`.
- **Publicação**: `port_forward_remove` e `dmz_remove` entram em `supportedActions`/`availableActions` exatamente quando `port_forward` e `dmz` seriam publicadas (mesma bancada, perfil, firmware e topologia de NAT completa). Equipamentos já testados antes desta versão herdam o desfazer de `port_forward`/`dmz` persistidos em `available_actions`, sem novo teste de conexão; o desfazer persistido sozinho, sem a criação correspondente, não publica nada. Huawei continua sem nenhuma ação.
- **Leitura das regras ativas (somente leitura)**: `GET /api/companies/:companyId/routers/:routerId/managed-rules`, aberto a leitor, operador e administrador da empresa (`404` fora do escopo, `403` para leitor global). Lê o equipamento ao vivo, não cria operação nem trilha de operação, não escreve no equipamento, respeita `ROUTER_CONNECT_TIMEOUT_MS` e devolve `{ available, portForwards, dmz, divergent, readAt }`. Lista apenas regras com a marca `corz-panel:` e campos coerentes de **todas** as WAN cadastradas, sem `.id`. `available: false` (HTTP 200, sem erro técnico) indica equipamento inativo, sem WAN cadastrada ou sem a ação de desfazer publicada (Huawei, MikroTik fora da bancada). `divergent` conta regras com a marca que foram alteradas, duplicadas ou apontam para WAN não cadastrada: por segurança não aparecem nem são removíveis. Falhas viram `502` e tempo esgotado `504`, sempre com mensagem sanitizada.
- **Limitações comprovadas no RouterOS 7.24 (NAT, conntrack e estado `inconclusive`)**:
  - **Conntrack (`conntrack_clear`)**: entradas podem reciclar `.id` entre `readState` e `execute`, e novas sessões podem surgir imediatamente após a remoção. A tupla é protocolo, `src-address`/`dst-address`/`reply-src-address`/`reply-dst-address` e as quatro portas correspondentes (campos separados na REST; porta ausente vale vazio). O adaptador envia `DELETE /ip/firewall/connection/<id>` individual somente quando `.id` e tupla ainda coincidem e nenhum contador regrediu; `404` é tolerado se a conexão expirou antes da remoção, mas "ACK sem efeito" (mesmo `.id`, mesma tupla e contadores que não regrediram no readback) falha sem reenvio. Ver 3.4 para a causa da correção e a validação real. Após o início de escrita (`writeStarted`), erros nunca recebem `preSend: true` e evoluem para `inconclusive`.
  - **Regras NAT (`port_forward` e `dmz`)**: apenas topologia IPv4 é aceita; regras recém-criadas podem retornar transitoriamente `invalid=true` no RouterOS (a verificação realiza espera curta limitada com polling antes de falhar como `inconclusive`). Regras `jump` na cadeia `dstnat`, listas/ranges de portas ou interfaces, regras ativas `invalid=true`, filtros `forward` bloqueantes ou ambíguos, colisões com portas de gerenciamento na WAN e conflitos pré-existentes bloqueiam a execução antes de `dispatched_at`.
  - **Precedência e isolamento de DMZ**: regras criadas pelo painel recebem comentário estruturado (`corz-panel:pf:v1;...`, `corz-panel:dmz:v1;...`, `corz-panel:dmz-mgmt-exclude:v1;...`). `port_forward` usa `place-before` antes de DMZ ativa; `dmz` é posicionada após regras específicas e exige exclusão prévia de portas de gerenciamento na WAN (`action=accept` em `dstnat` antes da DMZ ou `!mgmtHost` quando isolada), bloqueando com `topology_mismatch` caso a exposição do gerenciamento não seja comprovadamente segura.
  - **NAT da operadora / topologia externa**: uma operação `confirmed` prova apenas que a regra ou DMZ foi aplicada e verificada no roteador gerenciado. Falha de acesso externo causada por CGNAT, firewall da operadora ou roteador upstream sem encaminhamento não torna a regra do roteador incorreta; valide a topologia antes de repetir alterações.
  - **Estado `inconclusive`**: qualquer timeout, abort ou erro após `dispatched_at` (bem como verificação negativa ou tabela inconsistente em `verify()`) mantém a operação como `inconclusive`, travando novas operações naquele equipamento até conferência física/manual e resolução administrativa auditada.

## 5. Reconciliação após reinício e resolução administrativa

- Na inicialização, `reconcileInterrupted()` inspeciona linhas `running` usando `FOR UPDATE SKIP LOCKED` e o mesmo lock consultivo do PostgreSQL usado pelo executor. O lock distingue tentativas órfãs de operações ativas em outros processos. A reconciliação verifica o estado por leitura e preserva o bloqueio de tentativas inconclusivas.
- **Órfã sem `dispatched_at`** (qualquer tipo, inclusive `port_forward_remove` e `dmz_remove`): termina `failed` com o código `interrupted_before_send` e a mensagem "O servidor parou antes de enviar a alteração; nada foi aplicado no equipamento.". O `dispatched_at` é gravado e confirmado no banco antes de qualquer escrita no equipamento, então `NULL` prova que nada foi enviado: não há o que conferir (o equipamento nem é aberto), o equipamento não fica bloqueado e não é preciso resolução de administrador. O histórico mostra o rótulo "Interrompida antes do envio" e essa mensagem. O resumo da reconciliação conta essas linhas em `failed`.
- As regras a seguir valem para órfãs **com** `dispatched_at`.
- Tentativas órfãs de `conntrack_clear` tornam-se sempre `inconclusive`.
- Tentativas órfãs de `port_forward` e `dmz` só passam a `confirmed` se uma leitura somente-leitura comprovar positivamente a regra/DMZ exatamente solicitada; caso contrário permanecem `inconclusive`.
- Tentativas órfãs de `port_forward_remove` e `dmz_remove` seguem a mesma regra de leitura positiva, com a lógica inversa e só quando há `dispatched_at`: `confirmed` apenas se a leitura comprovar a **ausência** da regra exata (e, na DMZ, também das exceções de gerência do painel); regra ainda presente, leitura com dúvida ou com erro mantém `inconclusive`. Isso é seguro porque `dispatched_at` só é gravado depois de a leitura ter provado que a regra existia e antes do `DELETE`; logo, se ela não existe agora, o estado desejado foi alcançado e nada precisa ser reenviado. A reconciliação nunca chama `execute()` de novo e, com a configuração do equipamento alterada, a operação fica `inconclusive` sem sequer ler o equipamento.
- Uma operação `inconclusive` exige verificação manual fora do painel e resolução por administrador global com autenticação recente (`POST /api/operations/:operationId/resolve` ou a rota com escopo `POST /api/companies/:companyId/routers/:routerId/operations/:operationId/resolve`, com `{ reason }`), preservando `status: 'inconclusive'` no histórico e liberando novas operações no equipamento.

## 6. Passos operacionais: migrações 005 e 006, diagnóstico, testes, drift e rollback

1. **Migrações 005 e 006 e preparação**:
   - Execute `npm run db:migrate` para aplicar `005-router-diagnostics.sql` (colunas anuláveis `observed_model` e `observed_identity`, preservando cadastros existentes e histórico) e `006-router-operation-removals.sql` (amplia o `CHECK` de tipos de operação para o desfazer, sem perda de dados).
   - Valide acesso na rede de gerenciamento, hora NTP do equipamento e backup da configuração atual fora do painel. Em ambiente isolado de desenvolvimento/teste, configure `ROUTER_MANAGEMENT_CIDRS`, `ROUTER_HTTPS_TRUST_PROFILES` (preferencialmente CA + SAN do IP ou pin individual) e, apenas quando autorizado para ensaio na bancada, `ROUTER_MIKROTIK_BENCH_HOST`. Nunca aponte variáveis de teste ao banco ou equipamento de produção.
2. **Diagnóstico e testes automatizados**:
   - Execute `connection-test` pelo painel e confirme `connectionStatus: "valid"`, `observedModel: "RB750Gr3"`, `firmware: "7.24.7 (long-term)"`, `observedIdentity` e compatibilidade de `lanNetworks`/`wanTargets`.
   - Para suíte automatizada, utilize exclusivamente banco PostgreSQL descartável em loopback com `TEST_DATABASE_URL`, `TEST_BACKUP_SOURCE_URL` e `TEST_BACKUP_DESTINATION_URL` sintéticas e mutuamente distintas, executando `npm test` (ou testes focados) e `npm run build`.
3. **Homologação controlada no painel (bancada isolada)**:
   - **Redirecionamento de porta**: aplicar uma regra controlada de teste (TCP e UDP), verificar presença, `invalid=false` e precedência antes da DMZ na tabela do equipamento, validar tráfego a partir de origem externa autorizada, confirmar persistência após reinício e remover a regra ao concluir, preservando as demais regras.
   - **DMZ**: registrar o estado anterior (`previous_state`), aplicar DMZ para IP de teste, confirmar destino, exclusão de gerência e precedência após regras específicas, verificar após reinício e restaurar exatamente o estado anterior registrado.
   - **Desfazer (ainda pendente de homologação no hEX real)**: com um redirecionamento e uma DMZ criados pelo painel, abrir o equipamento, conferir em "Regras ativas no equipamento" que só as regras `corz-panel:` aparecem (e que uma regra manual idêntica não aparece), remover o redirecionamento e depois desativar a DMZ pelo botão da própria regra, confirmando na tabela NAT que a DMZ saiu antes das exceções de gerência e que o acesso HTTPS ao painel/roteador permaneceu durante todo o processo.
   - **Limpeza de conntrack**: validar com sessões conhecidas que a consulta/remoção por `.id` + tupla remove as entradas observadas sem afetar configurações persistentes e restabelece o acesso HTTPS ao painel/roteador.
4. **Detecção de drift pré-envio (`ROUTER_PROFILE_CHANGED`)**:
   - Antes de abrir o executor de ações (`openTarget`), o serviço envia `expectedProfile: { model: observedModel, firmware }` para `adapter.open()`, que exige ambos preenchidos e resonda o equipamento antes de criar o handle.
   - Somente quando o equipamento confirma `platform: "MikroTik"` e reporta modelo ou firmware positivo diferente do diagnosticado, `open()` lança `ROUTER_PROFILE_CHANGED` (`preSend: true`); o serviço invalida os diagnósticos (`connection_status = 'untested'`, `available_actions = '[]'`, mantendo `config_version`) no mesmo executor sem deadlock e bloqueia a operação (`failed: precondition_failed` com `dispatched_at` nulo).
   - Erros de autenticação, TLS, timeout ou ausência de `routerboard.model` não fingem drift: retornam o código sanitizado correspondente (inclusive `identity_mismatch` sem vazar diagnóstico bruto) e preservam o diagnóstico existente. Se o diagnóstico fresh ou `readState` perder a capacidade para a ação solicitada (ex.: topologia esvaziada), a sessão falha com `preSend: true` em `readState` antes de gravar `dispatched_at`.
5. **Rollback imediato**:
   - **No painel/serviço**: remova `ROUTER_MIKROTIK_BENCH_HOST`, `ROUTER_MIKROTIK_CONNTRACK_BENCH_HOST` e `ROUTER_MIKROTIK_NAT_BENCH_HOST` e reaplique a configuração para fechar as ações MikroTik. Caso exista operação `inconclusive`, confirme manualmente o estado real no roteador antes de registrar a resolução administrativa.
   - **No equipamento**: use o desfazer do painel ("Regras ativas no equipamento") ou, se ele não estiver disponível, restaure o estado anterior registrado (`previous_state` em DMZ) ou remova manualmente apenas as regras criadas com prefixo `corz-panel:` (`pf:v1`, `dmz:v1`, `dmz-mgmt-exclude:v1`), sempre nesta ordem: DMZ, exceção de gerência, redirecionamento. Confirme que o acesso de gerenciamento e as regras preexistentes permanecem intactos.
   - **No banco de dados**: as migrações `005-router-diagnostics.sql` (colunas opcionais) e `006-router-operation-removals.sql` (`CHECK` mais amplo) são aditivas; reverter o código da aplicação continua compatível com o schema. Só não apague linhas `port_forward_remove` ou `dmz_remove` do histórico antes de voltar a um código que não conheça esses tipos, pois o `CHECK` ampliado permanece no banco.
