# Corz · Controle da rede

Painel em português para acompanhar consultas DNS e bloquear domínios usando uma instalação existente do AdGuard Home.

- Login independente, contas de administrador e somente leitura.
- Dashboard por período e dispositivo, gráfico, ranking por domínio principal e mais bloqueados.
- Busca e paginação de domínios; bloqueio manual de domínio e subdomínios.
- Lista de regras simples, desbloqueio exato e histórico de autoria/data/resultado.
- SQLite persistente, importação periódica, retenção configurável e backup consistente.

A navegação principal tem três telas: **Ranking**, **Bloqueados** e **Usuários**. O ranking reúne busca, período, dispositivo e botão de bloquear. Gráfico, histórico de alterações e detalhes dos dados ficam recolhidos para manter a interface direta.

O aplicativo não altera DHCP, ACL ou NTP do roteador. Para aparecerem nas estatísticas, os dispositivos precisam usar o AdGuard como DNS. A contagem corresponde a consultas DNS, não a visitas ou páginas abertas.

## Executar localmente

Requer Node.js **24.13 ou superior da série 24** e npm. O banco usa `node:sqlite`, experimental nessa versão do Node. Não há módulo SQLite nativo para compilar.

```sh
npm ci
```

Copie `.env.example` para `.env` e preencha `ADGUARD_USERNAME`, `ADGUARD_PASSWORD` e `SETUP_TOKEN`. Para gerar o token:

```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"
```

O token precisa ter pelo menos 24 caracteres. Host, usuário e senha do AdGuard ficam no servidor; não use variáveis `VITE_*` para segredos. O frontend não lê arquivos de ambiente.

```sh
npm run build
npm start
```

Abra **http://localhost:3080**. Na primeira instalação, informe o token e crie seu administrador. A senha precisa ter pelo menos dez caracteres. Após criar a primeira conta, o cadastro inicial fecha. Novas contas são criadas na tela **Usuários** pelo administrador.

Nesta máquina, a configuração local já foi preparada e a conta `corz` foi criada. Sua senha exclusiva está no arquivo local ignorado `.local-access.md`. Ele e o `.env` não devem ser compartilhados nem incluídos em commit. O AdGuard continua usando sua conta de serviço original.

Para desenvolver com atualização automática, use `npm run dev` na mesma porta. A API e o frontend continuam na mesma origem. Para encerrar, use Ctrl+C no terminal que executa o servidor.

## Configuração

| Variável | Uso / padrão |
| --- | --- |
| `NODE_ENV` | `production`; em desenvolvimento, use o comando `npm run dev`. |
| `HOST` | `127.0.0.1` local; `0.0.0.0` dentro do container. |
| `PORT` | Porta interna do processo, `3080`. |
| `APP_ORIGIN` | Origem exata usada no navegador, sem caminho. Padrão `http://localhost:3080`. |
| `COOKIE_SECURE` | `false` para HTTP local; `true` quando `APP_ORIGIN` usa HTTPS. |
| `ADGUARD_URL` | Endereço do AdGuard sem `/control`, por exemplo `http://srv-thanos.corz.net.br:3000`. |
| `ADGUARD_USERNAME`, `ADGUARD_PASSWORD` | Conta de serviço do AdGuard. |
| `SETUP_TOKEN` | Segredo de instalação, mínimo 24 caracteres; continue definindo-o após o setup. |
| `DB_PATH` | Caminho do SQLite, `data/corz.sqlite` local. |
| `SYNC_INTERVAL_SECONDS` | Intervalo de coleta, padrão 30 segundos; jobs não se sobrepõem. |
| `RETENTION_DAYS` | Retenção local, padrão 90 dias. |

O navegador precisa usar exatamente `APP_ORIGIN`: acessar por `127.0.0.1` com origem configurada como `localhost` impede as gravações. Em implantação, configure o domínio real e HTTPS no proxy, com `COOKIE_SECURE=true`. Não é necessário habilitar CORS no AdGuard porque as chamadas são feitas pelo backend.

## Docker

Requer Docker Engine com Compose em execução. O Compose sobe **somente o painel** e reutiliza seu AdGuard atual.

```sh
docker compose up -d --build
docker compose logs --tail=50 painel
```

Abra http://localhost:3080. O volume `corz-data` mantém o banco entre reinícios e novas imagens. A configuração local `.env` não é incorporada à imagem; é injetada no container em execução. O Compose fixa a porta interna 3080 e o caminho `/app/data/corz.sqlite`.

Por padrão, a porta publicada só escuta em `127.0.0.1`. Para disponibilizar na rede, defina `BIND_ADDRESS` no `.env` como o IP da interface desejada (ou `0.0.0.0`), `PANEL_PORT` se quiser outra porta externa e ajuste `APP_ORIGIN` para o endereço que será usado no navegador. A configuração de proxy/domínio é uma etapa de implantação no servidor.

```sh
docker compose stop
docker compose start
```

Não use `docker compose down -v` para atualizar: essa opção apaga o volume do banco. Não execute simultaneamente duas instâncias do painel sobre o mesmo SQLite; a fila de escrita de regras é interna ao processo.

## Backup e restauração

O backup usa a API de backup SQLite e inclui transações confirmadas que ainda estão no WAL, mesmo com o painel aberto:

```sh
npm run backup
npm run backup -- data/backups/manual.sqlite
```

O comando não sobrescreve um arquivo existente. Em Docker:

```sh
docker compose exec painel node scripts/backup.mjs /app/data/backups/manual.sqlite
docker compose cp painel:/app/data/backups/manual.sqlite ./backup.sqlite
```

Para restaurar localmente: encerre o painel; faça uma cópia do banco atual; substitua o arquivo indicado em `DB_PATH` pelo backup e, **com o processo parado**, remova os arquivos adjacentes `<banco>-wal` e `<banco>-shm`, se existirem. Reinicie o aplicativo. Nunca substitua o banco enquanto o processo estiver aberto. No Docker, pare o serviço e faça a substituição no volume persistente, mantendo permissão de escrita para o usuário `node` (UID 1000). Guarde também a configuração `.env` em local separado e protegido. Os backups contêm usuários, hashes de senha, sessões e histórico de rede.

## Coleta, filtros e limites

O agrupamento usa `tldts` com a lista pública de sufixos: `www.exemplo.com.br` é contado em `exemplo.com.br`. Domínios auxiliares de serviços, como `googlevideo.com`, continuam separados. Nomes locais/reversos sem domínio registrável entram no total de consultas, mas não criam domínios fictícios no ranking. Motivos `Filtered*` do AdGuard contam como consultas bloqueadas.

As datas são armazenadas com horário original e precisão de nanossegundos para identidade; apresentação e períodos personalizados usam `America/Sao_Paulo`. Os dias personalizados são inclusivos. As consultas do fim do intervalo são excluídas após a meia-noite do dia seguinte.

A primeira coleta importa o histórico ainda disponível. A paginação fixa `older_than` um nanossegundo depois da consulta mais recente e usa `offset` dentro desse limite, evitando deslocamentos por novas consultas. Páginas são guardadas em staging com checkpoint; somente um conjunto verificado é incorporado aos dados visíveis. Após a importação inicial, a coleta usa watermark persistente e sobreposição de cinco minutos. Consultas completamente idênticas são preservadas por multiplicidade, com identidade calculada sobre campos imutáveis e horário preciso.

O AdGuard não fornece IDs estáveis nem snapshot transacional. Limpeza/rotação durante a importação, consultas inseridas com atraso maior que a sobreposição e alterações retroativas podem causar lacunas; o estado da coleta e a cobertura disponível aparecem no painel. O histórico anterior à retenção do AdGuard não pode ser reconstruído. A retenção local não aumenta a retenção remota.

Se o AdGuard falhar, o histórico local continua consultável. A lista de regras em cache fica marcada como desatualizada e o botão de desbloqueio é desabilitado. O painel guarda a tentativa na auditoria antes de escrever e confirma o efeito por sondagens de `check_host`; HTTP 200 da gravação não é tratado sozinho como efeito confirmado. Gravações ambíguas são reconciliadas antes de permitir nova tentativa.

As alterações preservam as regras existentes. Somente regras globais simples de domínio são editáveis pelo painel; exceções, regras com opções e listas continuam no AdGuard. A API de gravação substitui a lista inteira e não oferece comparação atômica: evite editar regras simultaneamente pelo painel e pela interface nativa. Retirar uma regra não elimina outros bloqueios ativos para o mesmo domínio.

DNS criptografado, VPN e cache dos dispositivos podem alterar ou contornar o efeito do bloqueio. O painel vê domínios, sem conteúdo ou caminhos das páginas HTTPS.

## Verificação

```sh
npm test
npm run build
```

Os testes usam SQLite temporário e AdGuard simulado; não alteram sua instância real. Cobrem autenticação, origem/CSRF, permissões, usuários, persistência, backup WAL, paginação/retomada, duplicatas/nanossegundos, filtros, retenção, regras exatas, atrasos de aplicação e falhas ambíguas. Testes de interface verificam estados vazios, troca de filtros e atualização após coleta em segundo plano.

Os testes de navegador usam Playwright com Chromium, em 1440×1000 e 390×844. Para executá-los contra uma instalação de testes já aberta:

```powershell
npx playwright install chromium
$env:E2E_LIVE='1'
npm run test:e2e
```

O teste real bloqueia e desbloqueia temporariamente `example.com`, cria/edita/remove um usuário de leitura e confere as permissões. A limpeza restaura as regras e remove o usuário temporário. Por padrão ele é ignorado; exige `E2E_LIVE=1`. `E2E_BASE_URL` permite selecionar outra instância; `E2E_USERNAME` e `E2E_PASSWORD` permitem fornecer uma conta de administrador. Sem essas duas últimas variáveis, utiliza a conta local indicada em `.local-access.md`. Capturas ficam em `artifacts/`, sem traces com senhas. Para execuções repetidas, use uma instância de QA com banco separado; o limite de tentativas de login continua ativo.

Veja `docs/adguard-api-validacao.md` para as verificações reais da API e `docs/api.md` para o contrato do aplicativo. A publicação no servidor remoto requer acesso de implantação; credenciais administrativas do AdGuard não dão acesso SSH/Docker ao host.
