import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

// Regression guard for the Compose default path: the URL contract refuses a
// non-loopback host without verify-full, so the bundled postgres must actually
// speak TLS with a CA delivered to the panel and the migration.
const read=(name)=>readFileSync(new URL(`../${name}`,import.meta.url),'utf8');
const compose=read('compose.yaml');
const example=read('.env.example');
const deploy=read('deploy/README.md');

// Returns only the lines of one top-level service, so assertions about mounts
// and entrypoints cannot accidentally match another service.
const service=(name)=>{
  const lines=compose.split(/\r?\n/);
  const start=lines.findIndex((line)=>line===`  ${name}:`);
  assert.ok(start>=0,`serviço ${name} ausente no compose`);
  let end=lines.length;
  for(let index=start+1;index<lines.length;index++)
    if(/^ {2}[A-Za-z0-9_-]+:\s*$/.test(lines[index])){
      end=index;
      break;
    }
  return lines.slice(start,end).join('\n');
};

test('Compose postgres opens verified TLS and reads the private TLS volume',()=>{
  assert.match(compose,/ssl=on/);
  assert.match(compose,/ssl_cert_file=\/tls\/private\/server\.crt/);
  assert.match(compose,/ssl_key_file=\/tls\/private\/server\.key/);
  assert.match(compose,/ssl_ca_file=\/tls\/private\/ca\.crt/);
  assert.match(compose,/corz-postgres-tls:\/tls:ro/);
});

test('Compose installs the server key as 0600 owned by postgres before initdb',()=>{
  assert.match(compose,/install -d -m 700 -o postgres -g postgres \/tls\/private/);
  assert.match(compose,/install -m 644 -o postgres -g postgres \/run\/secrets\/postgres_ca \/tls\/private\/ca\.crt/);
  assert.match(compose,/install -m 600 -o postgres -g postgres \/run\/secrets\/postgres_key \/tls\/private\/server\.key/);
  assert.match(compose,/postgres_key:\r?\n\s+file: \$\{POSTGRES_KEY_HOST_FILE/);
});

test('postgres-tls masks the image VOLUME with tmpfs while postgres keeps the named volume',()=>{
  const tls=service('postgres-tls');
  const postgres=service('postgres');
  assert.match(tls,/tmpfs:\r?\n\s+- \/var\/lib\/postgresql\/data:rw,noexec,nosuid,size=1m,mode=700/);
  assert.doesNotMatch(postgres,/tmpfs:[\s\S]*?\/var\/lib\/postgresql\/data/);
  assert.match(postgres,/corz-postgres:\/var\/lib\/postgresql\/data/);
});

test('postgres-tls rejects missing, empty or directory secrets before installing',()=>{
  const tls=service('postgres-tls');
  const install=tls.indexOf('install -d');
  assert.ok(install>0,'entrypoint precisa instalar depois do preflight');
  const guard=tls.slice(0,install);
  for(const [secret,variable] of [
    ['postgres_ca','POSTGRES_CA_HOST_FILE'],
    ['postgres_cert','POSTGRES_CERT_HOST_FILE'],
    ['postgres_key','POSTGRES_KEY_HOST_FILE'],
  ]){
    assert.match(guard,new RegExp(`"${secret}:${variable}"`));
    assert.match(guard,new RegExp(`file=/run/secrets/\\$\\$secret`));
  }
  assert.match(guard,/\[ ! -f "\$\$file" \]/);
  assert.match(guard,/\[ ! -s "\$\$file" \]/);
  assert.match(guard,/\[ ! -r "\$\$file" \]/);
  assert.match(guard,/verifique \$\$variable/);
  assert.match(guard,/exit 1/);
  assert.doesNotMatch(guard,/\b(cat|head|tail|od|xxd)\b/);
});

test('Compose shell variables in the postgres-tls entrypoint are escaped for Compose',()=>{
  const tls=service('postgres-tls');
  const script=tls.slice(tls.indexOf('command:'),tls.indexOf('user:'));
  const unescaped=[...script.matchAll(/(?<!\$)\$(?!\$)/g)];
  assert.deepEqual(unescaped.map((match)=>match.index),[]);
});

test('panel and migration mount the CA and the base Compose never publishes postgres',()=>{
  assert.match(compose,/secrets: \[database_url,postgres_ca\]/);
  assert.match(compose,/secrets: \[mfa_key,resolver_password,database_url,postgres_ca\]/);
  assert.doesNotMatch(compose,/5432:/);
  assert.match(example,/sslmode=verify-full&sslrootcert=\/run\/secrets\/postgres_ca/);
  assert.match(deploy,/subjectAltName=DNS:postgres/);
});
