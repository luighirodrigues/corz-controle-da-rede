# Painel Corz: proposta para implementação

Status: implementação, testes e revisão visual concluídos. Em 22/10/2026 o usuário pediu uma interface mais sucinta e autorizou Playwright; a navegação final usa Ranking, Bloqueados e Usuários, preservando as funções previstas. Evidências em `docs/VERIFICACAO.md`.

## Objetivo e evidências

Implementar o painel previsto em `RESUMO.md`, conectado à instância existente em `http://srv-thanos.corz.net.br:3000`. O login foi validado pelo navegador em 21/10/2026. A instância informa versão v0.107.79, proteção ligada e 25 consultas nas últimas 24 horas, todas identificadas como localhost (127.0.0.1). Isso não comprova que os dispositivos da residência já utilizam esse DNS.

O diretório inicialmente continha somente o resumo; não há aplicativo ou repositório Git existente. Após liberação do acesso de rede, os endpoints de leitura da API foram testados diretamente e responderam HTTP 200. Autenticação e paginação com `older_than` também foram verificadas. Com autorização específica do usuário, adicionar e remover `||example.com^` foi validado por `check_host` para o domínio e subdomínio, com restauração da lista original. Houve atraso observável entre regra salva e efeito no filtro, exigindo verificação de convergência. Evidências em `docs/resolver-api-validacao.md`; a implementação ainda precisa de seus próprios testes de integração.

## Abordagens consideradas

1. **Recomendada: aplicação própria com Node.js, React e SQLite.** Atende usuários, permissões, agrupamento de domínios e histórico independente. Exige serviço permanente e volume persistente. Um Docker Compose executará somente o painel, reutilizando o resolvedor DNS já instalado.
2. Interface consumindo apenas as estatísticas atuais do resolvedor DNS. Mais simples, mas não atende ranking completo com histórico próprio e filtros por dispositivo.
3. Ampliar ou personalizar a interface nativa do resolvedor DNS. Aproveita telas existentes, mas dificulta permissões independentes e manutenção após atualizações.

A entrega proposta é código local executável, documentação e configuração Docker. Publicação no servidor depende de acesso de implantação, que não foi fornecido. A credencial do resolvedor DNS permite administrar sua aplicação, não comprova acesso SSH ou Docker ao servidor.

## Direção visual

Interface em português brasileiro, com identidade “Corz · Controle da rede”. Navegação lateral, área de trabalho clara e tabelas como elemento principal. No celular, navegação recolhível e tabelas com rolagem horizontal contida.

- Fundo: #F3F6FA; superfície: #FFFFFF; texto: #172B4D.
- Navegação: #183153; ação principal: #1667C8; bloqueios e erros: #BC3545.
- Fonte: família sans-serif de sistema, com números tabulares nas contagens.
- Alinhamento à esquerda, hierarquia por tamanho e espaçamento, foco visível e contraste acessível.
- Gráfico de consultas ao longo do tempo e barras de participação no ranking; sem movimento decorativo.

Estrutura do dashboard:

```text
Menu              Visão geral                     Estado do resolvedor DNS
                  [Período] [Dispositivo] [Atualizar]
Visão geral       Consultas    Bloqueadas    Domínios    Dispositivos
Domínios          Gráfico de consultas no período
Bloqueados        Domínios mais consultados           Ação
Usuários          youtube.com       240 consultas      Bloquear
                  google.com        180 consultas      Bloquear
Conta / Sair      Última sincronização / cobertura do histórico
```

## Telas e comportamento

1. **Login e configuração inicial.** Criar o primeiro administrador em etapa protegida por token de instalação definido no servidor. Depois do primeiro cadastro, fechar esse fluxo. As contas do painel são independentes da conta de serviço do resolvedor DNS. Não há cadastro público.
2. **Visão geral.** Totais do histórico importado, série temporal, ranking por domínio principal e domínios mais bloqueados. Filtros: últimas 24 horas, sete dias, 30 dias e intervalo personalizado; todos os dispositivos ou um cliente específico. Exibir estado de conexão, última importação e cobertura real dos dados.
3. **Domínios.** Busca e paginação no histórico agregado, contagens e última consulta. Administradores podem bloquear pelo domínio principal e também informar um domínio manualmente; confirmar domínio e alcance antes de gravar. Leitores visualizam sem ações de escrita.
4. **Bloqueados.** Regras de domínio globais, busca, origem e estado atual. Mostrar autor/data quando registrados pelo painel; regras anteriores ou externas ficam identificadas como externas, sem inventar autoria. Administradores podem remover uma regra global de domínio explícita. Regras complexas, exceções, listas e serviços não serão convertidos ou removidos automaticamente. Ao remover uma regra, informar que outras listas ou regras ainda podem bloquear o domínio.
5. **Usuários.** Área exclusiva de administrador para criar, editar e remover contas; nome, login, senha e perfil administrador/leitura. Impedir remoção ou rebaixamento do último administrador e a exclusão da própria conta durante sua sessão. Alterações de senha ou perfil revogam sessões existentes.

## Arquitetura e contratos

- **Frontend React + Vite:** telas, formulários, filtros e estados de carregamento, vazio e falha.
- **Backend Node.js + Express:** autenticação, autorização, integração com o resolvedor DNS, histórico e agregações. Mesmo domínio para interface e API.
- **SQLite:** usuários, sessões, consultas importadas, progresso de sincronização e auditoria. Volume persistente com procedimento de backup documentado.
- **Cliente resolvedor DNS no backend:** autenticação HTTP Basic, timeout, validação das respostas e mensagens de erro sem credenciais. Host e credenciais por variáveis de ambiente no servidor; nunca no JavaScript público ou no repositório.
- **Coletor periódico:** importar `/control/querylog`, preservando timestamp original com precisão e dados suficientes para classificar a consulta; usar `tldts` para domínio registrável. `www.exemplo.com.br` vira `exemplo.com.br`; domínios auxiliares como `googlevideo.com` permanecem separados. Nomes locais e consultas de infraestrutura não devem produzir domínios principais falsos.
- **Agregações:** calculadas no banco próprio para o período e cliente selecionados. Exibir “consultas DNS”, não “visitas”, porque cache, aplicações e tarefas de fundo alteram essa relação.
- **Instalação:** Node.js compatível fixado no projeto, arquivos de exemplo sem segredos, Dockerfile e Compose com porta do painel separada da porta 3000 do resolvedor DNS.

## Sincronização e consistência

Importação inicial paginada do histórico disponível; atualizações periódicas sem sobreposição de execuções. Importação e checkpoint transacionais, com retomada após falha. Paginação deve seguir o cursor retornado pela API e detectar ausência de progresso, preservando timestamps de alta precisão. A estratégia de identidade/deduplicação será validada com a versão instalada, incluindo consultas idênticas no mesmo instante; não deduplicar somente por domínio, cliente e milissegundo.

Retenção padrão proposta: 90 dias no banco do painel, configurável. A importação inicial pode recuperar apenas o que o resolvedor DNS ainda guarda. Lacunas conhecidas e importação em andamento devem aparecer na interface; não prometer histórico completo antes da sincronização terminar. Horários armazenados em UTC, apresentados em America/Sao_Paulo. Limites de período definidos no servidor e compartilhados entre gráfico e tabelas.

Bloquear adiciona `||dominio^` à lista existente, preservando regras alheias. Desbloquear remove somente a regra exata escolhida. Serializar operações no painel, reler regras antes da gravação e verificar o resultado depois. A API substitui a lista inteira e não oferece transação com o banco local: edição simultânea pela interface nativa ainda é uma limitação a documentar. Registrar tentativas e resultados em auditoria; em timeout após envio, reconciliar antes de oferecer nova tentativa, sem registrar sucesso não verificado. Falha de auditoria após escrita externa deve ficar pendente para reconciliação.

## Autenticação e falhas

Senhas com hash resistente e salt, sessões opacas no servidor e cookie HttpOnly/SameSite com Secure quando servido por HTTPS. Verificar autorização em cada endpoint, origem/CSRF nas mutações e limitar tentativas de login. Credenciais e campos sensíveis não entram em logs. Recomendar proxy HTTPS para implantação, preservando o host atual até que haja configuração autorizada.

Se o resolvedor DNS ficar indisponível, manter leitura do histórico já importado e marcar os dados como desatualizados. Bloqueio só aparece como aplicado após confirmação externa. Não incluir dados fictícios no modo conectado. Estado vazio orienta verificar se os dispositivos utilizam esse DNS.

## Escopo de rede e implantação

Não alterar DHCP, ACL, NTP ou qualquer configuração do AR280 nesta entrega. As mudanças citadas no resumo continuam sujeitas à autorização específica. O painel poderá operar onde alcance a API do resolvedor DNS; o encaminhamento DNS dos dispositivos é uma etapa de rede independente.

Não substituir, reinstalar nem mudar a porta do resolvedor DNS existente. O usuário autorizou testes de bloquear/desbloquear por se tratar de uma máquina de testes; um ciclo com domínio e subdomínio já foi concluído e restaurado. Testes futuros devem usar regras temporárias controladas, preservar as regras alheias e conferir a limpeza. A suíte automatizada deve usar servidor simulado por padrão.

## Verificação e aceite

- Testes de autenticação, sessões, CSRF, permissões e proteção do último administrador.
- Testes com resolvedor DNS simulado para preservar regras, impedir duplicações, lidar com falhas e reconciliar gravações ambíguas.
- Testes do coletor para paginação, retomada, consultas com timestamps próximos/iguais e agrupamento `com.br`.
- Testes de agregação por período/dispositivo e persistência após reinício.
- Build de produção e verificação visual em desktop e celular, incluindo teclado, formulários, vazios e erros.
- Validação de leitura contra o resolvedor DNS real quando o processo Node tiver acesso à rede; indicar claramente qualquer impedimento restante.

O painel estará pronto quando as cinco telas funcionarem, dados e usuários persistirem, permissões forem impostas no backend, os bloqueios forem aplicados pelo contrato validado e a execução local/Docker estiver documentada. Uma prévia visual isolada não satisfaz esse aceite.

## Referências

- Requisitos locais: `RESUMO.md`.
- Contrato oficial da API: documentação oficial da API do resolvedor
- Evolução do contrato: documentação oficial da API do resolvedor

## Estado atual

O aplicativo foi construído conforme o plano de 22/10, com conta local, dados reais importados, testes e configuração Docker. O feedback posterior do usuário consolidou visão geral/domínios em Ranking; informações secundárias ficam recolhidas. Playwright verificou desktop, celular, bloqueios, usuários e teclado. A paginação final usa âncora `older_than` fixa um nanossegundo após o registro mais recente com `offset` dentro desse limite; a combinação foi validada na versão instalada. Staging e checkpoint duráveis permitem retomar backfill; após a primeira importação, watermark e sobreposição de cinco minutos limitam as próximas coletas. Consultas retroativas fora dessa sobreposição podem ser perdidas, porque a origem não oferece snapshot/IDs estáveis. Ver `README.md` e `docs/VERIFICACAO.md` para evidências.
