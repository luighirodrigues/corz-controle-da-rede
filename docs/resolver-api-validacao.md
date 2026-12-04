# Validação direta da API do resolvedor DNS

Data: 21/10/2026. Instância: `http://srv-thanos.corz.net.br:3000`.
Autenticação: HTTP Basic com a conta fornecida pelo usuário; credencial não registrada neste documento.

| Endpoint / teste | Resultado observado |
| --- | --- |
| `GET /control/status` | HTTP 200; versão v0.107.79, serviço e proteção ativos, DNS na porta 53. |
| `GET /control/stats` | HTTP 200; 25 consultas, zero bloqueadas por filtro; rankings e séries temporais presentes. |
| `GET /control/querylog?limit=3` | HTTP 200; três registros, com domínio, cliente, horário, motivo e regras. |
| `GET /control/querylog?limit=3&older_than=<horário do último registro>` | HTTP 200; três registros na página seguinte; página diferente e registro do cursor não repetido. |
| `GET /control/filtering/status` | HTTP 200; filtragem habilitada, duas listas e nenhuma regra personalizada. |
| `GET /control/clients` | HTTP 200; zero clientes persistentes, oito clientes automáticos. O campo `clients` é `null`: tratar como coleção vazia. |
| `GET /control/querylog/config` | HTTP 200; histórico habilitado, retenção de 90 dias, anonimização de IP desabilitada. |
| `GET /control/stats/config` | HTTP 200; estatísticas habilitadas, intervalo de um dia. |
| `GET /control/filtering/check_host?name=example.com` | HTTP 200; motivo `NotFilteredNotFound`. Consulta de avaliação, sem alterar regras. |
| `GET /control/status` sem autenticação | HTTP 401; acesso recusado. |

As primeiras tentativas anteriores à liberação de rede falharam por restrição de soquete local. Depois da liberação, a comunicação direta funcionou. Uma primeira formatação local do resultado de clientes falhou ao contar `null`; a nova consulta confirmou resposta válida e a necessidade de normalizar esse campo.

## Teste autorizado de bloqueio e desbloqueio

O usuário autorizou explicitamente testes de escrita nesta instância. Foi utilizada a regra temporária `||example.com^`, com a lista original conferida antes e depois de cada ciclo.

- `POST /control/filtering/set_rules` adicionando a regra: HTTP 200; leitura posterior confirmou a regra salva.
- `GET /control/filtering/check_host` para `example.com` e `www.example.com`: ambos retornaram `FilteredBlackList`, associados à regra de teste.
- `POST /control/filtering/set_rules` removendo somente a regra temporária: HTTP 200.
- Verificação posterior: ambos voltaram a `NotFilteredNotFound`.
- Estado final: zero regras personalizadas, lista idêntica à original, sem regra de teste remanescente.

A primeira checagem imediata retornou estados antigos após a gravação; uma consulta posterior confirmou normalização. O ciclo seguinte verificou o estado por sondagens com intervalo de 250 ms e prazo de 12 segundos. O bloqueio foi confirmado na primeira sondagem, cerca de 703 ms após iniciar a gravação. Na remoção, a primeira sondagem ainda indicava bloqueio; a segunda confirmou desbloqueio, cerca de 1.188 ms após iniciar a gravação. Os tempos incluem chamadas HTTP e não são uma garantia de latência. O painel deve distinguir regra salva de aplicação confirmada, verificando a convergência antes de anunciar sucesso.

## Limites da verificação

- Bloqueio e desbloqueio foram validados pela API de avaliação do filtro, incluindo subdomínio. Não foi testada resolução DNS direta pela porta 53 nem navegação de dispositivos da rede.
- Escrita de configurações, clientes e serviços não foi testada.
- A paginação foi verificada em duas páginas reais; testes de sincronização contínua, retomada e deduplicação ainda dependem do aplicativo.
- As únicas alterações no resolvedor DNS foram adição e remoção da regra temporária autorizada; o estado original foi restaurado. DHCP e roteador não foram alterados.
