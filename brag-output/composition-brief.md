# HyperFrames Composition Brief: Corz

## Objetivo e entrega
Vídeo curto de lançamento para apresentar o painel Corz ao público empresarial, em horizontal 1920 × 1080, com 22 segundos. Composição em `brag-output/composition/`; vídeo em `brag-output/brag.mp4`.

## Fontes
Projeto local: `index.html`, `README.md`, `src/App.jsx`, `src/styles.css`, `src/pages/Dashboard.jsx`, `Overview.jsx`, `Domains.jsx`, `Sites.jsx`, `Clients.jsx`, `Blocks.jsx` e a marca em `public/corz-branco.avif`. As telas são capturadas do aplicativo React real usando respostas de API simuladas e totalmente fictícias.

## Direção
Tom **polished**. Tema pedido: “O que toda empresa precisa para manter a produtividade mesmo em tempos atuais”. Mensagem: clareza sobre a rede ajuda o responsável a tomar decisões. Não prometer aumento comprovado de produtividade nem tratar consultas DNS como visitas a páginas. Evitar alegações inventadas, efeitos gratuitos e excesso de texto.

LOOK: editorial empresarial limpo, branco e grafite como o Corz, detalhes vermelhos contidos, tipografia Segoe UI, telas reais nítidas em grandes painéis, movimento suave e preciso.

Usar os cinco momentos de `brag-plan.md`: gancho, Dashboard, detalhe por site, confirmação de bloqueio e encerramento com a marca. Manter frases legíveis, sem narração. Textos principais: “Produtividade começa com clareza.”; “Enxergue os domínios consultados”; “Entenda quais dispositivos consultam cada site”; “Defina bloqueios com segurança”; “Mais visibilidade para decidir.”

## Som
“Happy Beats / Business Moves Vol. 12”, Sascha Ende, ende.app (CC BY 4.0), e sons Kenney CC0 copiados localmente; música discreta com fade, e poucos cliques/acentos suaves. Fonte de referência dos acentos musicais: `C:/Users/luigh/.codex/plugins/cache/brag/brag/0.5.0/skills/brag/assets/music/cues/happy-beats-business-moves-vol-12-by-ende-dot-app.music-cues.json`; acentos em 8,74, 13,11 e 17,47 s são apenas sugestões. Se extração de energia estiver disponível, aplicá-la discretamente à presença visual; caso contrário, dispensar.

## Requisitos
Usar apenas ativos locais e dados sintéticos; manter a cena legível no render; validar com `npx hyperframes check` e renderizar localmente. A versão final deve incluir imagem de capa extraída de uma cena estável, capa incorporada no primeiro quadro do MP4 e legenda para compartilhar com atribuição musical.
