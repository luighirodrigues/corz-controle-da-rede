# Estado da implementação e evidências

Data: 22/10/2026. Aplicação local: http://localhost:3080.

## Implementação entregue no diretório

Login/configuração inicial e as funções previstas estão implementados. Após o feedback do usuário, a navegação foi reduzida a Ranking, Bloqueados e Usuários: o ranking integra a lista completa de domínios e suas ações; gráfico e histórico ficam recolhidos. O backend impõe autenticação, origem/CSRF e perfis independentemente da interface. As credenciais reais estão em arquivos locais ignorados; o bundle público não contém esses valores.

## Verificações concluídas

| Requisito | Evidência observada |
| --- | --- |
| Autenticação, permissões, sessões e usuários | Suíte `tests/auth.test.mjs`; teste real criou/consultou/editou/removeu um usuário temporário, negou escrita do leitor com 403 e confirmou 401 na sessão após trocar a senha. |
| Persistência local | Processo Node reiniciado; login `corz` e as 122 consultas importadas continuaram disponíveis. |
| Histórico, agrupamento e filtros | Suíte `tests/sync.test.mjs`; API real do painel respondeu 200 para períodos, intervalo inclusivo de São Paulo, cliente, busca e paginação. O intervalo personalizado de 20–22/10 retornou 122 consultas, quatro domínios e um cliente com consultas; o diretório de clientes reconhece oito clientes conhecidos. |
| Coleta contínua, nanossegundos e retomada | Testes de âncora fixa com tráfego novo, multiplicidade de eventos idênticos, staging/checkpoint, falha parcial, coleta incremental com sobreposição, mudança de retenção e expiração durante retomada. |
| Bloquear/desbloquear pelo sistema | `POST /api/blocks` e `DELETE /api/blocks` reais para `example.com`; ambos confirmados pelo painel. A regra recebeu autoria de Luighi e registro de auditoria; a lista original foi restaurada e a regra temporária removida. |
| Regras externas e falhas ambíguas | Suíte `tests/blocks.test.mjs` para preservação, remoção exata, atraso de filtro, timeout, fila, tentativa pendente, variantes e autoria desconhecida em duplicações externas. |
| Regressões da interface | `tests/frontend.test.mjs` verifica série vazia, erro ao trocar filtros sem mostrar dados antigos e recarga após sincronização em segundo plano. |
| Build | `npm run build` concluído; JS público aproximadamente 260 kB (80,3 kB gzip), CSS aproximadamente 29 kB (6,9 kB gzip). |
| Backup SQLite | Teste de WAL ativo passou; `npm run backup` executado com a aplicação real aberta. Backup também executado dentro da imagem Docker. |
| Docker | `docker compose config --quiet` e `docker compose build` passaram; imagem iniciou como UID 1000, serviu frontend e API, conectou ao resolvedor DNS e importou 122 consultas. Container de teste atingiu estado `healthy`. A imagem final da interface sucinta foi reconstru?da e conferida na porta 3082: HTML, assets atuais e API de sess?o responderam 200; o container tempor?rio foi removido. |
| Volume persistente no Compose | Stack isolada `corz-painel-check`, mesma configuração com origem/porta de teste 3081. Após `up -d --force-recreate`, o volume preservou um administrador e 122 consultas. |
| Segredos | Varredura dos valores reais de senha/token em `src`, `server`, `dist`, `docs`, `tests` e `scripts`: nenhuma ocorrência. `.env` e `.local-access.md` confirmados como ignorados pelo Git. `.env` ausente dentro da imagem. |
| Revisão independente | Conformidade e qualidade/segurança de frontend e backend aprovadas após corrigir os achados; 28 testes de backend executados pelo revisor. |

Última execução completa: **`npm test`: 33 testes passaram, zero falhas**, seguida de build de produção bem-sucedido. O aviso `ExperimentalWarning` é emitido pelo `node:sqlite` do Node 24, descrito no README.

## Verificação visual concluída com Playwright

O usuário autorizou Playwright local e pediu uma interface mais sucinta. Foram verificadas e inspecionadas capturas de login, ranking, bloqueados e usuários em Chromium, nas larguras 1440×1000 e 390×844.

- `E2E_LIVE=1 E2E_BASE_URL=http://localhost:3090 npm run test:e2e`: **dois cenários completos passaram**, um desktop e um celular, em 14,4 segundos na execução registrada.
- A instância 3090 usou o mesmo backend e build de produção, com cópia consistente do SQLite em banco de QA separado e conexão ao resolvedor DNS real. A aplicação principal continuou na porta 3080.
- Fluxos: login; ranking completo; busca/vazio; período/dispositivo/datas; falha 502 e recuperação; confirmação/cancelamento de bloqueio; bloqueio e desbloqueio reais com restauração; histórico; criação/edição/remoção de usuário temporário; leitura sem botões de escrita; menu mobile, Escape, retorno de foco e navegação por teclado.
- Nenhum erro JavaScript de página foi registrado. Não houve overflow horizontal da página; a tabela de usuários no celular também ficou sem rolagem horizontal e manteve os nomes visíveis após edição.
- Na mesma captura desktop de ranking de 30 dias, as palavras visíveis passaram de 218 para 95, redução aproximada de 56%. Capturas e contagens estão em `artifacts/`.
- As capturas permitiram identificar e corrigir a associação de rótulo/descrição do domínio e a tabela de usuários no celular. As regressões foram reproduzidas antes das correções e verificadas novamente depois.

Capturas finais: `artifacts/ranking-desktop.png`, `artifacts/ranking-mobile.png`, `artifacts/bloqueados-desktop.png`, `artifacts/bloqueados-mobile.png`, `artifacts/usuarios-desktop.png`, `artifacts/usuarios-mobile.png` e `artifacts/login-*.png`.

## Escopo e limites

Não houve implantação no host remoto nem alteração no AR280. O código local, Docker e documentação estão disponíveis; implantar no servidor requer acesso de implantação. A aplicação usa o resolvedor DNS remoto fornecido.

Não há garantia de snapshot ou IDs estáveis na API do resolvedor DNS; consultas muito atrasadas, rotação e gravações nativas concorrentes têm os limites descritos no README. O bloqueio/desbloqueio foi confirmado pela API de avaliação dos filtros; a navegação e resolução DNS dos dispositivos da residência não foram alteradas nem testadas nesta implementação.
