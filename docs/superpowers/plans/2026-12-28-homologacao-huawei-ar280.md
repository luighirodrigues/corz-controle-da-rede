# Plano de homologação do Huawei eKit AR280

**Objetivo** — Liberar no AR280, pelo painel, as mesmas ações já liberadas no MikroTik hEX: limpar conntrack, redirecionar porta, DMZ e o desfazer dos dois. Cada ação só é liberada depois de confirmada no equipamento real.

**Equipamento** — `192.168.99.177`, SSH na porta 22. PC de teste na LAN: `192.168.112.177` (reservado; no levantamento inicial era `.203`). A senha não fica neste arquivo nem no repositório.

**Situação em 28/12/2026** — Levantamento feito por SSH só com consultas. Nenhuma configuração foi alterada. O adaptador atual **não funciona** neste equipamento: usa um canal SSH e um comando que ele não aceita, e exige outro firmware.

**Escrita liberada em 28/12/2026** — O equipamento é só de bancada e o PC da LAN é de testes. A fase 1 começou no mesmo dia; resultados na seção 3.

## 1. O que o equipamento respondeu

| Item | Resultado |
|---|---|
| Modelo e firmware | `AR280`, `V600R026C00SPC100B529` (lidos em `devm/physical-entitys`) |
| Impressão digital SSH (ED25519) | `SHA256:Dpi5oPiOldgZAqcTFHm/zOadMgrS5Qd+tyLlfv/j7z0` |
| WAN em uso, que também é a gerência | `GE0/0/4`, `192.168.99.177/24` fixo, gateway `192.168.99.1` |
| Segunda WAN | `MultiGE0/0/1`, `192.168.150.2/24` fixo, **sem link** |
| LAN | `Vlanif1`, `192.168.112.1/24` |
| Host da LAN | `DESKTOP-MVTSMRC`, `192.168.112.203`, na porta `GE0/0/1` |
| NAT | Só a regra de saída `default` (easy-ip nas duas WANs). Nenhum redirecionamento |
| Filtros e UPnP | `acl`, `sacl` e `upnp` vazios |
| Gerência exposta | SSH e web habilitados em `Vlanif1`, `GE0/0/4` e `MultiGE0/0/1`. Web em 80/443 com certificado autoassinado |
| Tempo de resposta | Login em 1 a 2,3 s; cada comando em cerca de 0,4 s |

### O que isso muda no projeto

1. **`exec` não funciona, `shell` funciona.** Pelo `exec` o canal fecha com código 255 e sem saída. Pelo `shell`, a resposta termina no prompt `[admin@HUAWEI]` seguido de `MDCLI> `.
2. **`display version` não existe.** Modelo e firmware saem de `display devm/physical-entitys`, em JSON.
3. **O firmware esperado está errado.** O código exige `V600R025C10SPC200B833`.
4. **O redirecionamento tem lugar próprio:** `nat-server/server-mappings/server-mapping`, com nome, protocolo, WAN por interface ou IP, faixa de portas externa, IP interno e faixa de portas interna. Não há campo de comentário, então a marca do painel vai no **nome** da regra.
5. **A limpeza de conexões é um comando só.** `reset-ipv4-session` aceita quantidade (padrão 100, máximo 1000 por chamada) e índice inicial. Não deve sofrer do problema do MikroTik, que apaga uma a uma.
6. **A sessão do painel não aparece na tabela de conexões.** Com SSH aberto, `ipv4-session-verbose` listou só as duas conexões do PC da LAN. A limpeza não deve derrubar o painel; confirmar na fase 1.
7. **Comandos de ação têm duas etapas.** O nome do comando abre uma vista e só `emit` executa. Confirmado em `ipv4-session-verbose`; falta confirmar em `reset-ipv4-session`.
8. **`rollback` não desfaz configuração.** Ele pertence ao módulo de software e volta a **versão do sistema**. O painel nunca deve usá-lo.
9. **Há gravação automática** (`autosave`, intervalo 30 e atraso 5, unidade não informada). Reiniciar o equipamento não é garantia de desfazer uma alteração.

## 2. Fase 0: preparar a bancada

- [x] Confirmar que o `192.168.99.177` é só de bancada e que o PC da LAN pode perder conexões durante os testes.
- [x] Autorizar a escrita no equipamento.
- [x] Guardar a configuração completa fora do repositório (`C:\Users\luigh\corz-backups\ar280-192.168.99.177\`).
- [ ] Garantir um segundo acesso, pela LAN: do `DESKTOP-MVTSMRC`, abrir `192.168.112.1` por SSH e pela web. É o caminho de volta se a DMZ derrubar a gerência pela WAN.
- [x] Reservar o IP do PC no DHCP: `192.168.112.177`. Sem a reserva, ele mudou de IP a cada reinício do roteador (`.203`, `.102`, `.177`).
- [x] Subir nele os ouvintes TCP 8080 e UDP 9000, liberados no firewall do Windows (script `servico-teste.ps1`, na pasta do backup).
- [ ] Manter `MultiGE0/0/1` desconectada até o teste de duas WANs. As duas têm rota padrão, e a resposta poderia sair pela WAN errada.

**Pronto quando** — backup guardado, acesso pela LAN testado e ouvintes respondendo dentro da LAN.

## 3. Fase 1: provar os comandos por SSH, sem o painel

Uma alteração por vez, sempre com leitura antes e depois e remoção no fim. Sintaxe confirmada no equipamento:

```
edit-config
nat-server server-mappings
server-mapping name corz-panel:pf:v1;tcp;18080
protocol tcp
global
interface-name GE0/0/4
quit
global-port
start-port 18080
quit
inside
start-ip 192.168.112.203
quit
inside-port
start-port 8080
quit
reverse-enable false
commit
```

Remoção, dentro de `nat-server server-mappings`: `remove server-mapping[name="..."]` e `commit`.

### Resultados de 28/12/2026

| Pergunta | Resposta no equipamento | Consequência para o adaptador |
|---|---|---|
| `commit` tem confirmação com prazo? | Não, só `<cr>` | Não há desfazer automático |
| A edição pendente é compartilhada? | **Sim.** O `commit` de uma sessão grava o que outra só tinha montado, inclusive de sessão que já caiu | Antes de montar, comparar `candidate` com `running` (0,4 s cada) e recusar se houver diferença. Não usar `discard` às cegas: ele apaga a edição do outro |
| E sair com edição pendente? | O equipamento pergunta, e uma resposta qualquer seguida de Enter tentou gravar | Sempre `discard` antes de `return` |
| A regra sobrevive ao reinício? | **Só com `save`.** Reinício real: a regra salva voltou idêntica e a não salva se perdeu. O equipamento ficou cerca de 65 s fora do ar | Mandar `save` (2,1 s, pede `y`) e conferir em `startup` |
| Quando o `autosave` grava? | Sem horário previsível: uma vez gravou em até 76 s após o `commit`; em outra, não tinha gravado depois de mais de 4 min | Não contar com ele para salvar, nem com o reinício para desfazer |
| Vários redirecionamentos para o mesmo PC? | Com `reverse-enable` ligado (padrão), a segunda regra TCP é recusada: "inside configuration is in conflict". Desligado, aceita várias | Gravar sempre `reverse-enable false` |
| Porta externa repetida ou faixa por cima? | Recusada: "global configuration is in conflict" | O equipamento também protege contra conflito |
| Mesmo nome de regra? | **Sobrescreve sem avisar** | Conferir o nome antes de gravar |
| Remover regra que não existe? | Aceita sem erro | Só a leitura prova a remoção |
| Nome da regra | 64 caracteres, `:` e `;` aceitos | Dá para usar a mesma marca `corz-panel:` do MikroTik |
| Tráfego de fora | **TCP e UDP confirmados de ponta a ponta.** Com o serviço de teste no PC: 18080 → 8080 (TCP) e 19000 → 9000 (UDP), 5 de 5 em cada. Também com resposta da Área de Trabalho Remota do PC: redirecionamento 33389 → 3389, DMZ na 3389 e, com a DMZ ativa, redirecionamento 7070 → 3389 vencendo a DMZ. O PC vê o IP real de quem chama | Redirecionamento viável nos dois protocolos. DMZ em UDP confirmada em 29/12/2026 (portas 9000 e 19001) |
| Faixa de portas | No máximo **256 portas** por regra | DMZ por faixas exigiria mais de 500 regras: descartada |
| DMZ total (regra sem protocolo e sem portas) | Aceita, mas **derruba SSH e web pela WAN na hora**, inclusive sessões abertas | Nunca gravar sozinha |
| DMZ total com exceções | **Funciona.** Três regras mandam TCP 22, 80 e 443 para o próprio roteador (`192.168.112.1`). SSH e web seguem pela WAN; o resto vai para o PC | É o desenho da DMZ. Exceções e DMZ entram no mesmo `commit` |
| Redirecionamento com DMZ ativa | Aceito, e tem prioridade: 18080 foi para a 8080 do PC, 3389 seguiu a DMZ | Mesmo comportamento do MikroTik, sem precisar ordenar regras |
| Ping e DNS do próprio roteador com DMZ | Continuam funcionando | Nenhuma exceção a mais |
| Sessão SSH ao gravar ou remover as exceções | A resposta do `commit` chega e a sessão cai em seguida | Reconectar para conferir. Sessão caída nunca pode ser lida como "nenhuma regra" |
| Limpar conexões | `reset-ipv4-session` com `session-number 1000` limpou **2.055 conexões em 0,96 s**, numa chamada | Resolve no Huawei o problema de escala do MikroTik |
| Limpeza repetida com conexões reais do PC | 6 de 6 sem erro, 0,7 s cada. Em 5 rodadas comparadas, das 12 entradas limpas só 1 reapareceu, e com `session-index` novo: era conexão recriada, não a antiga | Conferir por `session-index` + origem, destino e portas. Conexão nova logo após a limpeza é normal |
| Tabela de conexões vazia | O comando responde sem JSON, só com o prompt | Vazio com prompt íntegro é tabela vazia; sem prompt é falha |
| Listar conexões | 4,1 s a cada 1.000 | Conferir pelo contador `session-statistics`, não pela lista completa |
| Limpeza com DMZ ativa | A sessão que limpou sobreviveu; outra sessão do painel caiu | Uma sessão por operação |
| Sessões SSH abandonadas | Seguram a vaga até o `idle-timeout` (300 s); são 8 terminais simultâneos. Com as vagas ocupadas, o login passa e o terminal fecha com `exit 254` | Encerrar com `return` e `quit`, e tratar esse caso como "equipamento ocupado", sem envio |

Tempos com envio em lote: montar uma regra 0,4 s, `commit` 0,3 s, remover 0,4 s. Cabe com folga nos 15 s da operação.

### Fechamento da fase 1

- [x] Resposta do PC em UDP: 5 de 5 em 29/12/2026, com `servico-teste.ps1` rodando como administrador.
- [x] Limpeza: regras de teste removidas e `save` feito. Configuração ativa e de inicialização idênticas à de antes das regras, com a reserva de DHCP do PC mantida.

**Rede de segurança usada nos testes de DMZ** — `schedule-reboot-delay-time` com `save-flag false`, cancelado por `undo-schedule-reboot`. O padrão de `save-flag` é `true`, que **salvaria** a regra ruim. Serve para a bancada; não usar em cliente. Não é garantia: o `autosave` pode gravar a regra antes do reinício.

**Decisão ao fim da fase** — cada ação segue sozinha. Pelos resultados até aqui, as três ações e o desfazer são viáveis no AR280.

## 4. Fase 2: diagnóstico no adaptador (somente leitura)

Pode ser publicada sozinha: o AR280 passa a aparecer com conexão válida e sem ações.

- [x] Trocar `exec` por `shell` em `server/routers/adapters/huawei-ar280.mjs`: esperar o prompt, limitar tamanho e tempo e tratar `Error: ...` como falha.
- [x] Montar comandos só com valores validados. Nenhum texto do usuário vai direto para o terminal.
- [x] Ler modelo e firmware de `devm/physical-entitys` e o nome pelo prompt. O teste de conexão passa a devolver `model`, hoje ausente.
- [x] Ler LAN e WAN de `ifm/interfaces`: WAN é interface com NAT ligado e link ativo; LAN é `Vlanif` com IPv4.
- [x] Aceitar a linha `V600R026C00` para diagnóstico e guardar o firmware completo, com o `B529`.
- [x] Remover o valor padrão de modelo em `readState`: hoje, se a leitura falhar, ele responde `AR280` mesmo assim.
- [x] Estender ao Huawei a trava de topologia incompleta em `server/routers/service.mjs` (antes `freshMikrotikIncomplete`, agora `freshTopologyIncomplete`, para todas as marcas). Antes só valia para MikroTik: um AR280 com leitura incompleta publicaria NAT.
- [x] Implementar `ROUTER_PROFILE_CHANGED`, que bloqueia a ação se o modelo ou o firmware mudou desde o último teste.
- [x] Trocar as respostas simuladas de `tests/routers.test.mjs` por respostas reais, sem número de série nem MAC.

**Pronto quando** — **Testar conexão** no painel mostrar `AR280`, `V600R026C00SPC100B529`, LAN `192.168.112.0/24` e WAN `GE0/0/4`, sem nenhuma ação.

**Resultado (28/12/2026, branch `feat/huawei-ar280-diagnostico`)** — pronto. Pelo painel, em instância local contra o AR280 real, **Testar conexão** gravou `valid`, `AR280`, `V600R026C00SPC100B529`, nome `HUAWEI` e nenhuma ação. O adaptador leu LAN `192.168.112.0/24` e WAN `GE0/0/4`.

- Tempo: 2 a 2,4 s por teste. 12 testes seguidos e 11 quedas abruptas não prenderam terminal.
- Testes: 296, com 290 aprovados e as 6 falhas de `pg_dump` ausente que já existiam na `main`. E2E de empresas e roteadores: 32 de 32.
- A tela mostra a LAN e a WAN **cadastradas**. A leitura do equipamento é só comparada com elas; divergência ainda não gera aviso.
- Não conferido: WAN por DHCP ou PPPoE (na bancada o endereço é fixo).

## 5. Fase 3: ações no adaptador

- [x] Criar `server/routers/adapters/huawei-ar280-operations.mjs` com `readState`, `execute`, `verify` e `listManagedRules`, no mesmo contrato do MikroTik. Orquestração, histórico e tela já servem para os dois.
- [x] Marcar as regras pelo nome (`corz-panel:pf:v1;GE0_0_4;tcp;18080`, `corz-panel:dmz:v1;GE0_0_4`, `corz-panel:dmz-mgmt:v1;GE0_0_4;22`). Só remover quando nome e todos os campos coincidirem.
- [x] Antes de enviar, recusar conflito com regra manual, mapeamento UPnP, porta de gerência (22, 80, 443) e alteração pendente de outra sessão.
- [x] Gravar as exceções de gerência e a DMZ em um só `commit`, reconectar e conferir. Se a reconexão falhar, a operação termina inconclusiva. Na remoção, tirar DMZ e exceções também em um só `commit`.
- [x] Criar `ROUTER_HUAWEI_NAT_BENCH_HOST` com as regras da variável equivalente do MikroTik: IP exato, dentro de `ROUTER_MANAGEMENT_CIDRS`, perfil exato.
- [x] Cobrir com testes: conflito, queda após o `commit`, erro no `commit`, resposta cortada, regra alterada por fora e tempo esgotado.

**Resultado (29/12/2026)** — o adaptador real executou no AR280, ainda fora do painel:

| Ação | Resultado | Tempo total |
|---|---|---|
| Redirecionamento TCP 18080 → 8080 | Confirmado, com tráfego chegando ao PC | 7 s |
| DMZ para o PC | Confirmada. SSH e web seguiram pela WAN; TCP 8081 e 18081 e UDP 9000 e 19001 chegaram ao PC | 10 s |
| Repetir a mesma DMZ | Confirmada sem enviar nada | 4 s |
| DMZ para outro IP, com uma já ativa | Recusada antes do envio | 3,5 s |
| Redirecionar a porta 22 | Recusado antes do envio | 3,6 s |
| Redirecionamento com DMZ ativa | A 18080 seguiu o redirecionamento; o resto, a DMZ | 7 s |
| Desfazer DMZ e redirecionamento | Confirmados; o tráfego parou | 8,4 s e 6,8 s |
| Limpar conexões | Confirmado | 3 s |

Ao final, as configurações ativa e de inicialização ficaram idênticas às originais, sem edição pendente.

**Pelo painel, em instância local contra o AR280 real (29/12/2026)** — as três últimas rodadas completas passaram: redirecionamento, recusa da porta 443, DMZ, lista de regras, limpeza com DMZ ativa e o desfazer dos dois. Ao final, configuração idêntica à original. As rodadas anteriores mostraram o que o simulador não previa:

- **DMZ inconclusiva em 2 das 9 vezes, as duas primeiras.** A regra entrou e funcionou, mas a confirmação falhou em cerca de 0,5 s. **Causa não provada**: não se repetiu depois que passei a registrar as conexões. Os três pontos em que a conexão pode cair (resposta do `commit`, novo login e gravação) agora são conferidos em sessão nova, até 3 vezes, sem reenviar a mudança.
- **Limpar conexões com DMZ ativa: em 4 de 8 vezes a resposta não voltou**, embora a limpeza tenha sido feita. A conexão do painel também é limpa e, com DMZ, passa por uma regra NAT. O painel espera 3 s, abre sessão nova e compara as conexões, sem repetir o comando. As 2 vezes depois da correção foram confirmadas.
- **Limite de 8 usuários conectados, somando SSH e página web.** Cada mudança de DMZ (e cada limpeza sem resposta) prende uma vaga por 5 a 7 minutos. Mandar `quit` ou `exit` junto do `commit` foi testado e **não** evita. `cut-user-by-user-name` libera, mas derruba todas as sessões do mesmo login: não serve para o painel. Login pela página web sem sair prende por cerca de 30 minutos. O painel conta os usuários em `display aaa/alive-user-qrys` e recusa antes do envio se não sobrar vaga para reconectar.

**Incidente na bancada (29/12/2026)** — um script de teste chamou o adaptador direto, sem o orquestrador, e criou um redirecionamento da porta 22 da WAN para o PC. O SSH do roteador ficou inacessível. A regra foi apagada pela página web do roteador (Configuration → Device List → NAT → Port Mapping) e o SSH voltou. O próprio adaptador passou a recusar as portas de gerência e os conflitos, com teste.

## 6. Fase 4: aceite pelo painel

Instância de testes, com `ROUTER_HUAWEI_NAT_BENCH_HOST=192.168.99.177`.

| Teste | Esperado |
|---|---|
| Testar conexão | Válida, com modelo, firmware, LAN e WAN corretos |
| Redirecionamento TCP e UDP | Confirmado, com tráfego de fora chegando ao host |
| Porta externa 22, 80 ou 443 | Recusado antes do envio |
| Porta já usada por regra manual | Recusado antes do envio; regra manual intacta |
| DMZ | Confirmada; host recebe o tráfego; SSH e web do roteador continuam pela WAN |
| Redirecionamento com DMZ ativa | A porta específica segue o redirecionamento |
| Regras ativas e desfazer | Lista só as regras do painel; ao final, NAT igual ao inicial |
| Limpar conntrack | 5 de 5 confirmadas, mais uma com cerca de 2.000 conexões |
| Reiniciar com regras ativas | Regras idênticas e reconhecidas pelo painel |
| Queda do servidor antes e depois do envio | Mesmo resultado do MikroTik; nada reenviado |
| Isolamento entre empresas | Mesma bateria do MikroTik, sem escrita indevida |
| Firmware diferente do último teste | Bloqueado antes do envio (teste automatizado; no real, só se houver outro pacote) |

**Pronto quando** — todas as linhas passarem e a configuração final for igual ao backup, fora horários e contadores.

**Resultado (29/12/2026)** — bateria concluída no AR280 real; números e pontos de queda em `docs/operacao-roteadores.md`, seção 3.5. O painel de testes publicado cobriu conexão, redirecionamento TCP, recusa da 443, DMZ, regras ativas, limpeza e desfazer. UDP, reinício, quedas do servidor, isolamento, 5 limpezas seguidas e 2.102 conexões rodaram em painel local, para não derrubar o de testes.

- Regra manual na faixa 18070–18090: a 18080 foi recusada antes do envio, a 18095 foi aceita e removida, e a regra manual ficou intacta (painel local).
- Firmware diferente: só em teste automatizado.
- As correções desta fase foram publicadas no painel de testes em 29/12/2026.

## 7. Fase 5: liberar

- [x] Incluir `V600R026C00SPC100B529` em `HUAWEI_APPROVED_FIRMWARES` (`huawei-ar280.mjs`). Liberada pelo usuário em 29/12/2026. O modelo `AR280` já é exigido à parte.
- [x] Registrar a evidência em `docs/operacao-roteadores.md` e corrigir ali o firmware antigo e a dúvida entre `exec` e `shell`.
- [x] Publicar no painel de testes e repetir **Testar conexão** e uma ida e volta de cada ação.
- [x] Repetir o mesmo sem a variável de bancada, em painel local com `NODE_ENV=production`.
- [ ] Remover `ROUTER_HUAWEI_NAT_BENCH_HOST` do painel de testes (não muda mais nada).
- [ ] Levar para a `main` e publicar em produção. Depois, rodar **Testar conexão** em cada AR280 já cadastrado.

## 8. O que esta bancada não cobre

- **WAN por DHCP ou PPPoE.** As duas WANs daqui têm IP fixo. Antes de usar em cliente com WAN dinâmica, repetir os testes com `MultiGE0/0/1` em DHCP.
- **Duas WANs ativas.** Exige link na `MultiGE0/0/1`.
- **Outros firmwares.** Cada versão nova repete a fase 4.
- **Usuário próprio do painel.** A bancada usa `admin`. Falta descobrir se um grupo com menos permissão consegue alterar `nat-server`; em cliente, o painel deve ter usuário próprio.
