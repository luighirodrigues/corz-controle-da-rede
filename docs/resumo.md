# Resumo: novas features com resolvedor DNS e validação do AR280

**Datas:** 03 e 04/11/2026
**Contexto:** ideias de entrega para os clientes a partir da API do resolvedor DNS, requisitos de monitoramento pedidos (tráfego, banda, latência etc.) e teste real no Huawei eKit AR280 (`192.168.99.40`, acessado por VPN).

## 1. O que a API do resolvedor DNS permite e o painel ainda não usa

Hoje o painel usa só `status`, `querylog`, `filtering/status`, `filtering/set_rules`, `filtering/check_host` e a leitura de `clients`. Endpoints conferidos na especificação oficial (série v0.107).

| Feature | Endpoints | Observação |
|---|---|---|
| Bloquear aplicativos com um clique | `blocked_services/all`, `get`, `update` | O catálogo já inclui os domínios auxiliares de cada app (`googlevideo.com`, `ytimg.com`). |
| Horários | campo `schedule` do mesmo endpoint | A agenda define quando o bloqueio fica **pausado**, não quando vale. Só um intervalo por dia. |
| Nomear dispositivos e criar perfis | `clients/add`, `update`, `delete` | Perfis como Crianças, Visitantes, Funcionários, com apps, horário, controle parental e busca segura próprios. |
| "Por que esse site não abre?" + liberar | `check_host` + regra `@@\|\|dominio^` | Resolve falso positivo; cobre bloqueios vindos de outras listas. |
| Proteções prontas | `safebrowsing/*`, `parental/*`, `safesearch/settings` | Rede toda ou por perfil. |
| Relatório mensal "o que protegemos" | `stats`, `querylog?reason=...` | Ameaças barradas, sites mais usados, aparelhos novos. |
| Cortar a internet de um aparelho | `access/set` (`disallowed_clients`) | "Liberar por 30 min" exige o painel desfazer sozinho. |
| Pacotes de listas (anúncios, adultos, apostas) | `filtering/add_url`, `set_url`, `refresh` | Apostas é argumento comercial forte. |
| Proteção fora de casa | `apple/doh.mobileconfig`, DNS privado | Exige domínio e certificado HTTPS no resolvedor DNS. |
| Nomes internos | `rewrite/*` | Ex.: `impressora.escritorio`. |
| Privacidade/LGPD | `querylog/config`, `ignore_querylog` por aparelho | Retenção, anonimização, "não registrar a diretoria". |

**Antes de prometer:**
- Tudo por dispositivo depende de o resolvedor DNS ver o IP real de cada aparelho (DNS no DHCP do AR280 e reserva de IP).
- Só o `set_rules` foi testado com gravação. Clientes, serviços e configurações precisam do mesmo ciclo: gravar, confirmar, restaurar.
- Bloqueio por DNS cai com DoH ou VPN.
- Gravações substituem a lista inteira: ler, alterar, gravar e conferir, como já faz `server/blocks.mjs`.

**Sugestão de começo:** apps + horários + perfis por dispositivo, depois de resolver a identificação dos aparelhos.

## 2. Outras camadas e serviços

Cada pedido depende de uma camada diferente da rede.

| Camada | Bloqueia/filtra | Sites por usuário | Bloqueio na hora | Tempo no site |
|---|---|---|---|---|
| DNS (resolvedor DNS) | Sim | Só o domínio, por aparelho | Não (cache) | Estimativa grosseira |
| Firewall com inspeção | Sim, por categoria e app | Sim, com volume e duração | Quase (conexões novas) | Estimativa melhor |
| Programa no aparelho | Sim | Sim, até a página | Sim | **Real** |

- **DNS na nuvem:** NextDNS, Control D, DNSFilter (MSP), Cloudflare Zero Trust (Gateway, com WARP).
- **Firewall:** OPNsense + Zenarmor (melhor custo), ntopng (só observa), FortiGate, Sophos, Palo Alto, UniFi/Omada.
- **No aparelho:** CurrentWare, ActivTrak, Teramind, Time Doctor; Defender for Business/Intune; Tempo de Uso, Family Link, Family Safety, Qustodio. Ou extensão de navegador própria instalada por política.
- **Sem produto novo:** tempo estimado pelo DNS (intervalos de 5 min com consulta) e `cache_ttl_max` curto no `dns_config` para bloqueio mais rápido.
- **Pessoa não é aparelho:** identificar pessoa exige Wi-Fi com login (RADIUS), portal no firewall ou programa no aparelho.
- **LGPD:** medir tempo por site de funcionário é monitoramento. Só aparelhos da empresa, política escrita, histórico curto. O cliente é o controlador dos dados.

Os recursos e licenças dos produtos citados são de memória; conferir preço e licenciamento antes de fechar.

**Três níveis de oferta propostos:** (1) básico: painel atual + apps, horários, perfis, tempo estimado; (2) rede gerenciada: mini PC com OPNsense + Zenarmor; (3) empresa: CurrentWare/ActivTrak ou extensão própria nos PCs.

## 3. Requisitos pedidos e de onde vem cada dado

| Pedido | Fonte | Situação após o teste |
|---|---|---|
| Black list (sites maliciosos) | resolvedor DNS (malware + listas de ameaças) | Dá para fazer já |
| Tráfego | resolvedor DNS (consultas) + AR280 (bytes) | Consultas já existem; bytes vêm do AR280 |
| Tempo de acesso | Estimativa pelo DNS | Estimativa já; valor real só no aparelho |
| Sessão | Lista de aparelhos do AR280 | **Confirmado** |
| Latência para sites | Medidor dentro da rede do cliente | Novo; o NQA do AR280 só faz ping |
| Qualidade do link (google, g1, +1) | Mesmo medidor | Novo |
| Consumo de banda | Contadores da WAN do AR280 | **Confirmado** |
| Velocidade (picos) | Contadores da WAN + teste agendado (LibreSpeed/iperf3) | Picos **confirmados**; teste contratado é externo |

O medidor precisa rodar **dentro da rede do cliente**; medindo de fora, a latência seria a do link da Corz. Evitar a CLI da Ookla (termos de uso pessoal).

**Perguntas a fechar com quem pediu:** banda por aparelho ou total do link; o que "sessão" significa; quais 3 sites; "velocidade" é pico ou teste do plano; quem vê (cliente ou só a Corz) e se haverá alertas.

## 4. Validação do AR280 (acesso por SSH, MDCLI)

Pela VPN, o AR280 responde em `192.168.99.40` (SSH, 80, 443). `192.168.112.1` não é alcançável pela VPN. A chave SSH do PC não é aceita; o acesso foi por senha. O roteador hoje reporta software V600R026C00SPC100 (o RESUMO.md antigo registra V600R025C10SPC200B833).

### O que funciona (testado com tráfego real: ~760 MB em 7 min)

| Item | Resultado |
|---|---|
| Banda do link | WAN `MultiGE0/0/1` (1 Gbps): bytes e pacotes, erros e descartes. Taxa de entrada/saída e % de uso atualizam a cada **10 s**. Picos do fast.com: **97,7 Mbps down / 60 Mbps up**. O % é sobre 1 Gbps, não sobre o plano contratado. |
| Consumo por aparelho | `terminal-mng/terminal-infos`: bate com a WAN (949,7 MB vs ~960 MB down; 573,6 MB vs ~588 MB up). `rx-frames`/`tx-frames` são **bytes acumulados**. Atualiza só a cada **5 min**; `tx-rate`/`rx-rate` são bits/s no instante da atualização (média, não pico). |
| Sessões | MAC, IP, online/offline, primeira e última conexão, última desconexão, tempo total online. |
| Tipo do aparelho | Identificou sozinho "Personal Computer / Windows OS", cabo, Eth-Trunk10. |
| Carga | CPU 5-10%, memória 36% (46-47% com SAC ligado). |
| NTP e fuso | NTP em `200.160.0.8` (a.ntp.br), fuso Brasília. A pendência do relógio atrasado está resolvida. |

### Limites e achados

- **NQA** (teste de qualidade do roteador) só faz **ICMP por IP**: latência mín/média/máx, perda, jitter. Nada configurado. Não mede DNS nem carregamento de site.
- **SNMP v2c** ativo, community só de leitura, source interface `Vlanif1`. O roteador o marca como **risco alto** (recomenda v3). Não foi testável pela VPN; os mesmos contadores saem pelo SSH.
- No início do teste não havia aparelho na rede interna (`192.168.112.x`), nem AP de Wi-Fi gerenciado. O PC de teste ficou em `192.168.112.10` (porta GE0/0/4).
- Contadores de sessão: 0 conexões ativas na primeira leitura.
- Os campos de Wi-Fi por aparelho (SSID, canal, RSSI, taxas) não foram validados por falta de AP.

## 5. SAC (identificação de aplicativos): ligou, mas não gera dados

- O recurso existe (`qos-mqc/sac`) e permitiria bytes por app e por IP, além de bloquear ou limitar apps na conexão (vale na hora, ao contrário do DNS).
- Foi ligado `sa-enable true` (commit sem erro, sem aviso de licença). A base `default-sdb/sa-sdb.zip` está no aparelho.
- O log de diagnóstico mostra o motor carregando as assinaturas sem erro (`infoCode: 0, egnErrCode: 0`). Também aparece `WMP:SAC_ERR: wsac api null` (módulo de Wi-Fi).
- A tela web tem "Top10 Applications" (ligada com "Turn On"), mas ficou **sem dados** após mais de 20 minutos de uso. `qos-mqc/sac/app-traffic-statistics` também continua vazio.
- Hipótese **não confirmada**: o Top10 depende de AP gerenciado reportando dados, ou de algo mais que este firmware não expõe. Neste firmware não há opção de estatística de aplicativo por interface (só contadores por ACL).
- A documentação do NetEngine AR (V300R019) descreve a estatística por aplicativo ligada por interface; no AR280 desta versão isso não existe no esquema.

**Caminhos para decidir:** deixar o SAC ligado e reverificar no dia seguinte; testar com um AP eKit; abrir chamado na Huawei com as evidências acima; ou usar o plano B (resolvedor DNS identifica o app pelos domínios + AR280 dá os bytes por aparelho, sem bytes por app).

## 6. Alterações feitas no roteador

Tudo o que não aparece aqui foi só consulta (`display`, `tree`, ajuda).

| Mudança | Quem fez | Como desfazer |
|---|---|---|
| `qos-mqc/sac/global-config/sa-enable` = `true` | Comando rodado pelo usuário (`.ar280-sac.mjs on`) | `node .ar280-sac.mjs off` |
| `qos-mqc/sac/global-config/report-kpi-enable` = `true` | Tela web ("Turn On") | **Não** é revertida pelo script; desligar na tela web ou pela CLI |
| `eca/fault-detects`: `app-trend` = `true` | Tela web | Idem |

Uma tentativa de gravação direta de configuração pelo assistente foi bloqueada pelo modo automático do Claude Code; a gravação seguiu por comando rodado pelo próprio usuário. Um retrato da configuração antes das mudanças está no scratchpad da sessão (`ar280-config-antes-sac.txt`); copiar para um lugar permanente se for útil como referência.

## 7. Plano em entregas

1. **Entrega 1 (dias):** proteção contra malware e listas de ameaças, relatório "ameaças bloqueadas por aparelho", alerta de aparelho insistindo em site malicioso, tempo estimado por site (marcado como estimativa).
2. **Entrega 2 (sem comprar equipamento):**
   - banda e picos da WAN a cada 10-30 s, % do plano contratado;
   - consumo por aparelho a cada 5 min;
   - sessões dos aparelhos ("Celular da Ana: online das 8h12 às 17h40") e tipo/SO;
   - medidor dentro da rede: AR280 (`192.168.112.1`) → roteador da operadora (`192.168.99.1`) → `1.1.1.1`/`8.8.8.8` → google, g1 e um terceiro site, com latência, jitter, perda e disponibilidade;
   - teste de velocidade agendado (LibreSpeed/iperf3) e botão para o suporte.
3. **Entrega 3 (só se exigirem tráfego por app/site):** SAC funcionando, ou ntopng com espelhamento de porta, ou mini PC com OPNsense + Zenarmor.

Se a Corz já usa Zabbix ou LibreNMS, a entrega 2 sai quase pronta por lá e o painel só lê a API.

## 8. Pendências e segurança

- [ ] Decidir o destino do SAC (manter, testar com AP, chamado Huawei) e, se desligar, reverter também `report-kpi-enable` e `app-trend`.
- [ ] **Trocar a senha do `supcorz`**: ela passou pelo chat durante os testes.
- [ ] **Criar um usuário só de leitura** no roteador para o painel, em vez de usar o `supcorz`.
- [ ] Corrigir os riscos marcados pelo roteador: SNMP v2c, senha sem expiração, complexidade baixa, sem histórico de senhas.
- [ ] Apagar `.ar280-sac.mjs` (raiz do projeto) e o arquivo de senha no scratchpad quando o SAC for resolvido.
- [ ] Definir onde roda o servidor (dentro da rede do cliente) e confirmar a stack.
- [ ] Validar banda por aparelho e dados de Wi-Fi com mais aparelhos e, se possível, um AP.
- [ ] Testar gravação de clientes, serviços e configurações do resolvedor DNS (gravar, confirmar, restaurar) antes de oferecer as features da seção 1.
- [ ] Confirmar com quem pediu os requisitos da seção 3.

## Fontes

- [SAC Application Identification, NetEngine AR V300R019 (Huawei)](https://support.huawei.com/enterprise/en/doc/EDOC1100112355/b86f10ac/sac-application-identification)
- [Huawei eKitEngine AR280 Datasheet](https://download.discomp.cz/Huawei/Datasheets/Huawei_eKitEngine_AR280_Enterprise-Grade_2.5GE_Multi-Service_Router_Datasheet.pdf)
- [What Is Smart Application Control (SAC)? (Huawei)](https://info.support.huawei.com/info-finder/encyclopedia/en/SAC.html)
- Especificação OpenAPI do resolvedor DNS (`openapi/openapi.yaml`, branch master, série v0.107)
