# Operação de roteadores, homologação e limites

> Estado atual de produção: nenhum adaptador real de escrita está habilitado. Equipamentos sem verificação em bancada publicam `availableActions: []` e não executam mutações remotas.

## 1. Separação entre conexão, ação e verificação

- **Teste de conexão (`connectionStatus`)**: valida alcance pela rede de gerenciamento configurada, identidade do equipamento (chave de host SSH ou perfil de confiança HTTPS), credenciais, modelo e firmware, além de conferir redes LAN e alvos WAN quando suportado pela leitura. Alterar host, porta, transporte, usuário, credencial, impressão digital SSH, perfil HTTPS, LAN ou WAN incrementa `configVersion` e invalida o teste anterior (`connectionStatus = 'untested'`).
- **Execução de operação (`status`)**: registra e autoriza a tentativa em `router_operations` antes de conectar ao equipamento, usando `configVersion` validada e chave de idempotência fornecida pelo cliente.
  - `running`: tentativa reservada e em andamento; bloqueia novas operações e alterações cadastrais do equipamento (`409`).
  - `confirmed`: execução realizada e **confirmada por leitura positiva posterior** no equipamento.
  - `failed`: falha antes do envio (sem rota, identidade divergente, autenticação, conflito de regra/DMZ ou divergência de LAN/WAN). Não altera o equipamento e não bloqueia novas tentativas.
  - `inconclusive`: falha ou tempo limite após início do envio, ou verificação positiva ausente/inconclusiva. **Mantém o bloqueio de novas ações** no roteador até resolução administrativa explícita.

## 2. Por que a produção mantém `availableActions: []`

No **Huawei eKit AR280** (`V600R025C10SPC200B833`), o levantamento inicial registrou apenas consultas em modo somente leitura via SSH/MDCLI (ver [RESUMO.md](../RESUMO.md)). Ainda não há evidência de bancada para comandos de escrita, persistência pós-reinício e reversão para `conntrack_clear`, `port_forward` e `dmz` no AR280 nem no MikroTik RouterOS.

Por segurança operacional:
- Nenhuma entrada de usuário ou variável de produção habilita adaptadores simulados.
- Nenhum comando de escrita não validado em bancada é incluído ou habilitado por padrão.
- Cada ação só deve ser publicada em `availableActions` após homologação completa em equipamento de bancada.

## 3. Topologia de NAT, pré-requisitos e diferenças de resultado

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

## 4. Reconciliação após reinício e resolução administrativa

- Na inicialização, `reconcileInterrupted()` inspeciona apenas linhas `running` realmente órfãs usando `FOR UPDATE SKIP LOCKED`, sem interferir em execuções vivas de outros processos e **sem reenviar comandos de escrita**.
- Tentativas órfãs de `conntrack_clear` tornam-se sempre `inconclusive`.
- Tentativas órfãs de `port_forward` e `dmz` só passam a `confirmed` se uma leitura somente-leitura comprovar positivamente a regra/DMZ exatamente solicitada; caso contrário permanecem `inconclusive`.
- Uma operação `inconclusive` exige verificação manual fora do painel e resolução por administrador global com autenticação recente (`POST /api/operations/:operationId/resolve` com `{ reason }`), preservando `status: 'inconclusive'` no histórico e liberando novas operações no equipamento.

## 5. Checklist de homologação e reversão em bancada

Antes de habilitar qualquer ação de escrita para um modelo/firmware:

1. **Preparação**: validar acesso na rede de gerenciamento, identidade SSH/HTTPS, hora NTP do equipamento e backup da configuração atual fora do painel.
2. **Teste de leitura**: executar `connection-test` e confirmar correspondência exata de modelo, firmware, `lanNetworks` e `wanTargets`.
3. **Redirecionamento de porta**: aplicar uma regra controlada de teste, verificar presença e precedência na tabela do equipamento, validar tráfego a partir de origem externa autorizada e remover a regra ao concluir, confirmando preservação das demais regras.
4. **DMZ**: registrar o estado anterior (`previous_state`), aplicar DMZ para IP de teste, confirmar destino/precedência e restaurar exatamente o estado anterior registrado, verificando conectividade normal.
5. **Limpeza de conntrack**: validar que a consulta de sessão antes/depois remove as entradas observadas sem afetar configurações persistentes do equipamento.
6. **Reversão imediata**: caso ocorra resultado `inconclusive` ou comportamento inesperado em bancada, interromper novas execuções no painel (o bloqueio já fica ativo), restaurar o estado anterior registrado (`previous_state` no caso de DMZ) ou remover manualmente a regra de teste no equipamento e só então registrar a resolução administrativa.
