# Revisão de segurança — Corz — 22/10/2026

Avaliação: há bons controles de autenticação e autorização, mas o conjunto ainda requer correções antes de exposição fora de um ambiente restrito. Não é uma certificação nem um pentest completo.

## Escopo e método

Revisão de server/, autenticação, banco, integração resolvedor DNS, Docker, configuração local, permissões Windows e pontos de renderização no frontend. Execução dos 33 testes existentes, npm audit e verificações HTTP em instância isolada com banco em memória e usuário fictício. Nenhum usuário ou bloqueio real foi alterado. Nenhuma credencial é reproduzida neste relatório.

Não havia listener na porta 3080 no momento da inspeção. Portanto, os testes HTTP reproduziram os caminhos de execução localmente em porta temporária. Não foram examinados firewall externo, proxy implantado, imagem Docker com scanner de SO ou a segurança interna do resolvedor DNS; não foi feito teste de carga.

## Achados prioritários

### 1. Alta — arquivos sensíveis disponíveis sem autenticação no modo de desenvolvimento

Referência: server/index.mjs:17. O middleware Vite é montado fora da proteção /api. GET /.local-access.md e GET /data/corz.sqlite retornaram HTTP 200, com bytes idênticos aos arquivos locais. O arquivo de acesso contém credencial em texto claro; o banco contém hashes, histórico e outros dados. /.env retornou 403.

Condição: servidor iniciado com --dev (npm run dev), acessível ao atacante. HOST local é 127.0.0.1, reduzindo exposição de rede; não há prova de acesso externo ou incidente anterior. NODE_ENV=production não impede --dev.

Contraprova: no caminho de produção, os mesmos URLs retornam o HTML da SPA e não os arquivos sensíveis.

Correção: negar arquivos sensíveis e data/ explicitamente no servidor de desenvolvimento, manter dados fora da raiz servida, impedir --dev em produção e incluir testes de não exposição. Remover o armazenamento desnecessário de senha em texto claro; se o modo dev esteve acessível a terceiros, trocar credenciais e revogar sessões.

### 2. Alta — permissões locais excessivas sobre segredos e banco

Get-Acl confirmou BUILTIN/Usuários com leitura e Usuários autenticados com modificação em .env, .local-access.md e data/ por herança. Outro usuário local autorizado pelo Windows pode ler credenciais/histórico e potencialmente modificar dados; acesso de escrita também pode comprometer a integridade das contas.

Correção: ACL restrita à conta que executa o serviço e administradores, incluindo arquivos do banco, WAL e backups. A exclusão do Git e do contexto Docker está correta, mas não protege acesso pelo sistema de arquivos.

### 3. Alta — conexão com resolvedor DNS usa HTTP e Basic Auth

A configuração local usa http: para um endereço que não é loopback. server/resolver.mjs:3 envia Basic Auth: base64 não fornece criptografia. Um agente com capacidade de observar ou alterar esse tráfego pode obter credenciais e histórico ou adulterar respostas. Não foi realizada interceptação.

O painel está configurado para http://localhost:3080, COOKIE_SECURE=false e HOST=127.0.0.1. Isso limita a exposição local, mas não deve ser simplesmente aberto à LAN/Internet.

Correção: HTTPS validado para resolvedor DNS ou túnel autenticado; HTTPS no acesso remoto ao painel com configuração de cookie correspondente.

### 4. Alta prioridade — runtime Node com correções de segurança pendentes

Runtime observado: v24.13.1; Dockerfile fixa node:24.13.1-bookworm-slim em ambas as etapas. A versão oficial 24.22.1, de 21/10/2026, é uma atualização de segurança com correções de gravidade alta. Não foi demonstrada exploração de uma CVE nesta aplicação. npm audit não verifica o runtime nem os pacotes do SO da imagem.

Correção: atualizar runtime e imagem para uma versão suportada com os patches, reconstruir a imagem e repetir os testes.

Fontes oficiais:
- https://nodejs.org/en/blog/release/v24.22.1
- https://nodejs.org/en/blog/vulnerability/october-2026-security-releases

### 5. Média, dependente da política — leitura permite histórico de toda a rede

server/app.mjs:39–46. Usuário viewer fictício recebeu 200 em /clients, /domains?client=other-device e /audit; /users foi corretamente negado com 403. O filtro Por usuário não é uma barreira de permissão. Não existe vínculo de conta com dispositivos autorizados.

Isso é coerente se viewer significa operador de leitura da rede inteira. Não serve para contas pessoais que só deveriam consultar o próprio histórico. Definir a política e, se necessário, aplicar escopo no backend, não apenas na interface.

### 6. Média — limitação de login pode causar bloqueio coletivo

server/app.mjs:16–17. Limite em memória de 10 tentativas por IP/rota em 15 minutos, contando logins corretos. Reprodução: 10 logins corretos retornaram 200; o 11º retornou 429. Usuários sob o mesmo IP podem bloquear uns aos outros. Atrás de proxy, sem trust proxy restrito, todos podem ser vistos como um único IP. O contador reinicia com o processo e não é compartilhado entre instâncias.

Correção: política que combine IP e conta, falhas consecutivas, armazenamento adequado à implantação e configuração explícita de proxies confiáveis. Não habilitar trust proxy irrestritamente.

## Melhorias complementares

- Sessão dura 12 horas; não há MFA nem expiração por inatividade. Priorizar MFA para administradores e acesso remoto.
- Auditoria registra bloqueios, mas não cobre login, criação/remoção de usuários e mudanças de perfil/senha.
- Consultas SQLite síncronas e agregação de todos os domínios antes da paginação podem afetar disponibilidade com volume elevado. Não foi feito teste de carga.
- O limite de 20 MB da resposta do resolvedor DNS é verificado após response.text(); não limita a memória durante o recebimento. Considerar leitura com limite progressivo.
- Backups contêm dados sensíveis e não recebem criptografia pela aplicação; verificar proteção do volume e política de retenção.

## Controles positivos verificados

- 33 testes passaram; npm audit informou zero vulnerabilidades conhecidas em 125 dependências contabilizadas.
- Senhas com scrypt e salt aleatório; tokens aleatórios com 32 bytes e hash da sessão no banco.
- Cookies HttpOnly e SameSite=Strict; Secure ligado à configuração HTTPS.
- Validação de Origin e token CSRF nas ações autenticadas.
- APIs privadas negam acesso anônimo; alterações administrativas exigem admin no servidor.
- Revogação de sessões ao trocar senha/perfil; proteção do último administrador.
- Queries parametrizadas, validação de entradas e limite de JSON de 16 KB.
- CSP e demais headers Helmet presentes no caminho de produção; React sem pontos de HTML bruto encontrados nesta revisão.
- Docker executa como usuário node; publicação padrão em loopback; arquivos sensíveis ignorados pelo Git e Docker.

## Ordem sugerida

1. Fechar exposição do modo dev e restringir ACLs/segredos locais.
2. Proteger transporte com resolvedor DNS e atualizar Node/imagem.
3. Definir escopo de leitura, corrigir rate limit e ampliar auditoria.

Esta entrega é uma análise: não foram aplicadas correções de segurança, alteradas ACLs ou trocadas credenciais.
