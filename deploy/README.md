# Implantação interna/VPN

Guia revisável; não autoriza deploy nem altera a máquina atual. Defina host, domínio interno, responsáveis, RPO/RTO e janela de manutenção. Esta entrega usa **PostgreSQL 17** e uma instância Node; réplica exige revisão.

1. Provisione conta dedicada sem privilégios e uma base PostgreSQL 17 exclusiva com papel próprio. O painel não abre SQLite. Código readonly; diretório de trabalho e backups privados: UID 1000, diretórios 0700, arquivos 0600, `umask 077`. No Windows valide ACL/herança com administrador e outra conta sem privilégios; preserve recuperação administrativa antes de remover acessos.
2. Gere chaves independentes de 32 bytes base64 para MFA e backup pelo mecanismo protegido do host. Não imprima em CI. Não guarde junto ao PostgreSQL ou ao backup de dados. Mantenha cópia controlada e registro de acesso. Secrets Compose locais são arquivos montados, não um cofre criptografado; confirme leitura pelo UID da aplicação e proteção no host.
3. Prepare `.env` privado, o arquivo de `DATABASE_URL_FILE` e conta dedicada no resolvedor DNS. Configure HTTPS/CA confiável no resolvedor DNS. Para CA interna instale a cadeia nos clientes e no Node (`NODE_EXTRA_CA_CERTS` com mount readonly). Em conexões a outro host, o padrão é TLS verificado (`sslmode=verify-full`) e recomenda-se informar `sslrootcert` com o mesmo bundle de CA na URL; pool, `pg_dump`, `pg_restore` e `psql` leem esse arquivo pela configuração normalizada. Não dependa de CAs padrão diferentes entre Node e libpq (`~/.postgresql/root.crt`). Loopback usa `sslmode=disable` por padrão. A URL não aceita parâmetros que redirecionam host/porta/usuário/banco. No Compose o host é o serviço `postgres`, então o caminho padrão já abre TLS no servidor e a URL precisa de `sslmode=verify-full&sslrootcert=/run/secrets/postgres_ca`: a CA é montada read-only em `migrate` e `painel`. Provisione uma CA própria e um certificado de servidor com `subjectAltName=DNS:postgres` (`extendedKeyUsage=serverAuth`) e grave a chave privada 0600 no host; aponte `POSTGRES_CA_HOST_FILE`, `POSTGRES_CERT_HOST_FILE` e `POSTGRES_KEY_HOST_FILE`. O serviço one-shot `postgres-tls` copia os três arquivos para um volume exclusivo, ajusta dono `postgres` e modo 0600 da chave antes do initdb; o processo do banco continua sem root e o healthcheck TCP é preservado. Para renovar, recrie `postgres-tls` e `postgres` (`docker compose up -d --force-recreate postgres-tls postgres`), preservando o volume de dados. HTTP é permitido somente em 127.0.0.1/::1 com túnel autenticado documentado e `RESOLVER_LOOPBACK_TUNNEL=true`; teste isolamento e identidade do túnel. resolvedor DNS em rede de cliente alcançada por VPN pode usar HTTP com `RESOLVER_URL=http://<IP privado>:<porta>` e `RESOLVER_PRIVATE_HTTP=true`; hostnames não são aceitos nesse modo, e a senha trafega sem TLS na LAN do cliente e entre o painel e o gateway VPN.
4. Adapte `nginx.conf.example`: IP interno/VPN, domínio e certificado. Proxy substitui headers do cliente e não registra tokens. Configure `TRUSTED_PROXIES` com IP exato observado; Docker pode apresentar gateway bridge. Não confie em toda a rede. Porta Node fica loopback e bloqueada aos clientes, mesmo na rede interna.
5. Firewall permite 443 somente pela rede interna/VPN. Valide por outro dispositivo interno e por origem externa, conservando evidência. VPN e certificado não substituem login. Não exponha dev nem HTTP público.
6. Execute `npm ci`, `npm run db:migrate`, build/testes/auditorias e scanner da imagem/OS final. Guarde versão/digest/resultados sem segredos. Prepare propriedade do volume do PostgreSQL antes do Compose. Mantenha readonly/cap_drop/no-new-privileges/limites do Compose. Certifique-se de que só uma instância do painel está ativa e que o PostgreSQL está saudável antes de iniciar o servidor; em implantação manual, rode `npm run db:migrate` antes de `npm start`.
7. Faça backup e restauração isolada antes do corte. Use `pg_dump --format=custom` cifrado no envelope `CORZBK01`; para o ensaio, informe `RESTORE_DATABASE_URL_FILE` com um PostgreSQL descartável **vazio**, diferente da origem e do banco do painel, e confirme com `--confirm`. A origem padrão é o banco do painel; `RESTORE_SOURCE_URL` é só para backup de outra base. Restauração e quarentena rodam na mesma transação com trava de vazio; falha intermediária não confirma dados e não derruba schema. Pare a versão anterior; o banco começa vazio e o primeiro administrador entra por convite local. Não há /setup remoto em produção.
8. Homologue login+MFA, permissões, recuperação/revogação e caminho ao resolvedor DNS de teste. Coordene rotação de credenciais antigas em texto claro e da conta resolvedor DNS. Só depois elimine cópias desnecessárias como `.local-access.md`, preservando acesso de recuperação. Essas ações não foram feitas automaticamente.

Rollback exige versão endurecida e schema compatível, com serviço parado. Restaure pelo script de quarentena; reconcilie identidades. Nunca reabra dev nem restaure sessões para recuperar serviço. Não apague o volume do PostgreSQL de um processo ativo. Consulte [operação](../docs/operacao-seguranca.md).

## EasyPanel App com PostgreSQL externo

1. Crie um serviço **App** com origem Git. Use o repositório do projeto, a branch `feat/empresas-e-roteadores`, caminho `/` e o builder **Dockerfile** com o arquivo `Dockerfile`.
2. Use um PostgreSQL 17 separado, com banco e usuário dedicados. Configure a rede para que o App alcance o banco pela porta interna `5432`. Publique apenas o domínio do App.
3. Em **Environment** do App, configure `APP_ORIGIN` com a URL HTTPS exata do painel, `COOKIE_SECURE=true` e `DATABASE_URL` com a conexão do PostgreSQL. O modo padrão usa `sslmode=verify-full`. Para um PostgreSQL restrito à rede privada, use `sslmode=disable` e informe em `DATABASE_PLAINTEXT_HOST` o mesmo hostname privado usado na URL. Remova parâmetros de certificados dessa URL ao usar o modo sem TLS. Por exemplo:

   ```dotenv
   DATABASE_URL=postgresql://usuario:senha@projeto_postgres:5432/corz_rede?sslmode=disable
   DATABASE_PLAINTEXT_HOST=projeto_postgres
   ```

4. Defina chaves independentes de 32 bytes em base64 em `MFA_KEY` e `ROUTER_CREDENTIAL_KEY`. Para restaurar um banco existente, use as chaves da origem. Configure também `RESOLVER_URL`, `RESOLVER_USERNAME` e `RESOLVER_PASSWORD` com os dados da interface do AdGuard Home. A URL contém o protocolo, o host e a porta do AdGuard. O painel acrescenta `/control`. Quando o resolvedor usar HTTP em IP privado, defina `RESOLVER_PRIVATE_HTTP=true`. Se `RESOLVER_PASSWORD_FILE` estiver definido, o arquivo tem prioridade.
5. Em **Deploy**, configure uma réplica e use o comando abaixo para aplicar as migrações antes da inicialização. Aponte o domínio HTTPS para a porta interna `3080` e faça o deploy.

   ```sh
   sh -ec 'node scripts/migrate.mjs && exec node server/index.mjs'
   ```

6. Para um banco vazio, abra o **Shell** do App e execute `node scripts/bootstrap-admin.mjs`. Informe nome e login. Use o token em **Ativar convite** no painel dentro de 30 minutos. A mensagem **Use o provisionamento local** na tela de cadastro indica que o primeiro administrador deve ser provisionado por esse fluxo.

Para diagnosticar sincronização, abra **Sobre os dados** no rodapé. O App usa autenticação Basic nos endpoints `/control/status` e `/control/querylog` do AdGuard. Se ambos retornarem `401` a partir do contêiner, confira as credenciais em uso e se há bloqueio de tentativas no AdGuard. Se o login do AdGuard retornar `429` com `Retry-After`, pause o App, aguarde o prazo informado e volte a iniciá-lo para retomar a coleta.

## EasyPanel com PostgreSQL externo (Compose)

Crie um serviço Compose com origem Git e selecione `compose.easypanel.yaml` na raiz do repositório. O Compose instala somente o painel e aplica as migrações antes de iniciar. Use um banco PostgreSQL 17 dedicado, acessível a partir do contêiner.

Ative **Create .env file** no EasyPanel e configure estas variáveis:

- `CORZ_APP_ORIGIN` com a URL HTTPS do painel.
- `DATABASE_URL` com a conexão do PostgreSQL externo, por exemplo `postgresql://usuario:senha@db.example.com:5432/corz_rede?sslmode=verify-full`. Codifique caracteres especiais do usuário e da senha na URL. Para CA privada, monte o certificado no contêiner e inclua `sslrootcert` com o caminho montado. Se o banco estiver em uma rede privada sem porta publicada, a configuração aceita `sslmode=disable` junto com `DATABASE_PLAINTEXT_HOST` igual ao hostname privado da URL (por exemplo, `advanced_corz-db`). Nesse caso, a conexão entre App e banco trafega sem criptografia.
- `CORZ_MFA_KEY` e `CORZ_ROUTER_KEY` com chaves independentes de 32 bytes em base64. Em uma migração de dados, use as chaves da origem.
- `RESOLVER_URL`, `RESOLVER_USERNAME` e `RESOLVER_PASSWORD` para um resolvedor HTTPS acessível pelo painel. Para subir com o DNS desconectado, deixe essas três variáveis vazias e defina `CORZ_OFFLINE_RESOLVER_KEY` com um valor aleatório.

Configure o domínio HTTPS apontando para o serviço interno `painel` na porta `3080`. Em um banco novo, gere o primeiro convite com `node scripts/bootstrap-admin.mjs` no terminal do contêiner. Para mover uma instalação que usa um volume local, faça backup, restaure e verifique o banco de destino antes de trocar a conexão e redeployar.
