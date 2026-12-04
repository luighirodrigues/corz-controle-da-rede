# Painel de acessos e bloqueio de sites: resumo da validação

**Datas:** 20 e 21/10/2026
**Status:** viabilidade validada. Nenhuma alteração foi feita no roteador.

## Objetivo

Montar um painel web pra rede de casa com:

- login com senha e cadastro de usuários;
- dashboard com os sites mais acessados, contando só o domínio principal (ex.: `youtube.com`), não as páginas;
- lista de domínios com opção de **bloquear** e uma tela com os **bloqueados**.

## 1. O que foi verificado no equipamento

Tudo foi feito por SSH, só com comandos de consulta.

| Item | Resultado |
|---|---|
| Equipamento | **Huawei eKit AR280** (não é MikroTik RouterBoard) |
| Firmware | V600R025C10SPC200B833 |
| CLI | MDCLI (nova CLI da Huawei, responde em JSON) |
| Portas abertas | 22 (SSH), 80/443 (interface web) |
| Portas fechadas | 830 (NETCONF), 8291/8728/8729 (MikroTik), 21, 23 |
| RESTCONF | não disponível (404) |
| Modo de operação | `local-network`, funcionando como gateway e controlador de Wi-Fi (AC) |

### Topologia

```
Internet
   │
192.168.99.1  (roteador da operadora)
   │
192.168.99.40 (WAN do AR280, IP recebido por DHCP)
   │
AR280: 192.168.112.1/24 (gateway, DHCP, DNS relay ligado)
   │
Dispositivos da casa (192.168.112.x), com DNS = 192.168.112.1
```

- DNS que o AR280 usa pra sair (recebidos por DHCP): 192.168.99.1, 8.8.8.8, 1.1.1.1.
- O PC usado nesta validação está em **outra rede** (192.168.18.18, gateway 192.168.18.1) e chega no roteador por rota.
- **Observação:** o relógio do roteador estava cerca de 8 dias atrasado (respondeu 12/10/2026 quando a data era 20/10/2026). Vale configurar NTP antes de confiar em horários de log.

### O que o roteador tem

- **ACL + filtro de tráfego global:** bloqueia por IP e porta. Serve pra impedir que os dispositivos usem outro DNS.
- **Entradas fixas de DNS:** só nome exato, sem curinga. Não foi testado se valem pros dispositivos que usam o DNS relay.
- **Lista de dispositivos:** IP, MAC, primeira e última conexão, tempo online.
- **Automação:** SSH + MDCLI com saída em JSON.

### O que o roteador não tem

- Filtro de URL ou de domínio.
- Histórico de consultas DNS.
- Exportação de tráfego (sem NetStream/NetFlow).
- Informação do que cada dispositivo acessou: a lista de dispositivos não mostra tráfego nem sites.

**Conclusão:** o ranking de sites mais acessados não tem como sair do AR280. É preciso um servidor DNS na rede.

## 2. Arquitetura proposta

```
Dispositivos ──DNS──► Servidor na rede 192.168.112.x
                      ├── resolvedor DNS (DNS + histórico + bloqueio)
                      └── Painel web (login, usuários, dashboard, bloqueios)
                               │
                               └── SSH ──► AR280 (DHCP e ACL)
```

### Mudanças necessárias no AR280

Só serão feitas quando você autorizar:

1. **DHCP:** passar a entregar o IP do servidor como DNS, no lugar de 192.168.112.1. Assim cada dispositivo aparece separado no painel.
2. **ACL:** bloquear as portas 53 (DNS) e 853 (DNS criptografado) pra qualquer destino que não seja o servidor. Isso impede que alguém escape do controle configurando 8.8.8.8 na mão.

### Como funciona o bloqueio

É pelo DNS: o domínio bloqueado para de resolver, incluindo todos os subdomínios.

## 3. API do resolvedor DNS

Todos os caminhos começam com `/control`. A autenticação é HTTP Basic, ou `POST /control/login` com nome e senha.

### Consultas

| Função | Endpoint |
|---|---|
| Totais, mais acessados, mais bloqueados, clientes que mais consultam, gráfico ao longo do tempo | `GET /control/stats` |
| Histórico de cada consulta (paginação com `older_than`, `limit`, `offset`, e busca com `search`) | `GET /control/querylog` |
| Período guardado nas estatísticas | `GET /control/stats/config`, `PUT /control/stats/config/update` |
| Período guardado no histórico | `GET /control/querylog/config`, `PUT /control/querylog/config/update` |

### Bloqueios

| Função | Endpoint |
|---|---|
| Ler as regras atuais (lista de bloqueados) | `GET /control/filtering/status` → campo `user_rules` |
| Gravar as regras (bloquear e desbloquear) | `POST /control/filtering/set_rules` com `{"rules": [...]}` |
| Serviços prontos (YouTube, TikTok, Instagram…) | `GET /control/blocked_services/all`, `GET /control/blocked_services/get`, `PUT /control/blocked_services/update` |
| Dispositivos com nome | `GET /control/clients`, `POST /control/clients/add`, `.../update`, `.../delete` |

### Regras de bloqueio

```
||youtube.com^                          bloqueia youtube.com e todos os subdomínios
||youtube.com^$client=192.168.112.50    bloqueia só pra um dispositivo
```

Desbloquear é tirar a regra da lista e gravar de novo.

## 4. O que fica por conta do painel

1. **Usuários e permissões.** O resolvedor DNS só tem contas de administrador, sem níveis de acesso. O painel cuida do login, dos usuários e dos perfis (admin, só leitura) e conversa com o resolvedor DNS usando uma conta de serviço.
2. **Agrupar pelo domínio principal.** O `/stats` traz o nome completo (`www.youtube.com`, `rr3---sn-xyz.googlevideo.com`) e só os primeiros colocados. O painel lê o `/querylog` de tempos em tempos, agrupa usando a lista oficial de sufixos de domínio (biblioteca `tldts`) e salva num SQLite próprio. Assim dá pra filtrar por período e por dispositivo sem limite de quantidade.
3. **Histórico de bloqueios.** Quem bloqueou cada domínio e quando, registrado no banco do painel.

### Telas previstas

- Login
- Dashboard: domínios mais acessados por período e por dispositivo, totais, mais bloqueados
- Domínios: lista com busca e botão **Bloquear**
- Bloqueados: lista com botão **Desbloquear**
- Usuários: criar, editar e remover; perfil admin ou só leitura

### Stack sugerida

Node.js + SQLite + resolvedor DNS, tudo num `docker compose`.

## 5. Limitações conhecidas

- **DNS criptografado (DoH/DoT):** navegadores e apps que usam DNS criptografado conseguem contornar o bloqueio. Dá pra reduzir bloqueando a porta 853, o domínio `use-application-dns.net` (que desliga o DoH automático do Firefox) e os provedores de DoH mais conhecidos, mas não elimina 100%.
- **VPN:** quem estiver numa VPN fica fora do controle.
- **Cache de DNS:** o bloqueio pode levar alguns minutos pra fazer efeito nos dispositivos.
- **Só o domínio:** por causa do HTTPS, o painel vê o domínio, nunca a página.
- **Domínios auxiliares:** alguns sites usam outros domínios por trás (o YouTube usa `ytimg.com` e `googlevideo.com`), e esses aparecem separados. Dá pra criar no painel um mapeamento que junta esses domínios.
- **Bloqueio só no roteador:** é possível com as entradas fixas de DNS, mas cada endereço exato (`www.`, `m.`…) precisa de uma entrada, não foi testado se vale pros dispositivos, e o ranking continua impossível.

## 6. Pendências

- [ ] **Definir onde vai rodar o servidor.** Precisa ficar ligado o tempo todo e estar na rede 192.168.112.x (Raspberry Pi, mini PC ou PC antigo). O PC desta validação está em outra rede.
- [ ] Confirmar a stack (Docker + Node.js + SQLite) ou indicar outra preferência.
- [ ] Autorizar as mudanças no AR280 (DHCP e ACL).
- [ ] Configurar NTP no AR280, por causa do relógio atrasado.
- [ ] **Segurança:** trocar a senha do usuário `supcorz`, que passou pelo chat, e criar um usuário só pro painel no roteador.
