# Interface sucinta

O usuário autorizou Playwright e pediu menos texto, com foco em ranking, botão de bloquear, bloqueados e usuários.

## Ajuste aprovado pelo pedido do usuário

- Navegação principal: Ranking, Bloqueados e Usuários.
- Ranking completo com busca, período, dispositivo e ação de bloquear; contadores curtos. Gráfico e mais bloqueados ficam em detalhes opcionais.
- Remover slogans, descrições repetidas, legendas de métricas e explicações permanentes. Manter mensagens curtas em erros e confirmações.
- Bloqueados com ação de desbloquear. Histórico fica recolhido; autoria e dados persistentes continuam disponíveis.
- Usuários com lista e botões de criar/editar/remover; login direto.
- Detalhes de cobertura, retenção e DNS em uma seção opcional, sem avisos extensos no fluxo normal.

## Execução

- [x] Simplificar páginas e componentes, preservando permissões e funcionalidades.
- [x] Verificar pelo Playwright as telas e interações em desktop e celular, teclado, vazios e ausência de overflow.
- [x] Confirmar bloqueio/desbloqueio real de teste com restauração e CRUD de usuário temporário.
- [x] Executar testes/build, revisar alterações e atualizar evidências.

Dois cenários Playwright completos passaram em desktop e celular. A revisão independente aprovou as alterações. Capturas inspecionadas em `artifacts/`; o ranking teve redução de aproximadamente 56% das palavras visíveis na comparação registrada.
