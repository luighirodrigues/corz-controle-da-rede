import test from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import tls from "node:tls";
import {
  createHash,
  createSign,
  generateKeyPairSync,
  X509Certificate,
} from "node:crypto";
import {
  buildHttpsTrustOptions,
  createMikrotikRouterOsAdapter as createRealMikrotikRouterOsAdapter,
  MIKROTIK_APPROVED_PROFILES,
} from "../server/routers/adapters/mikrotik-routeros.mjs";
import { createMikrotikRestClient } from "../server/routers/adapters/mikrotik-rest-client.mjs";
import { createAdapterRegistry } from "../server/routers/adapters/index.mjs";

// Os testes de bancada simulam um perfil ainda sem aprovação (approvedProfiles: []).
// A liberação do perfil aprovado em produção tem testes próprios, com o adaptador real.
const createMikrotikRouterOsAdapter = (options = {}) =>
  createRealMikrotikRouterOsAdapter({ approvedProfiles: [], ...options });

// --- Pure Node.js X.509 v3 DER/PEM test certificate generator (no openssl binary required) ---

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLen(buf.length), buf]);
}

const derSeq = (...items) => derTag(0x30, items);
const derSet = (...items) => derTag(0x31, items);
const derOctet = (buf) => derTag(0x04, buf);
const derUtf8 = (str) => derTag(0x0c, Buffer.from(str, "utf8"));
const derBitString = (buf) => derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
const derInt = (val) => {
  let buf = Buffer.isBuffer(val) ? val : Buffer.from([val]);
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
};

function derOid(oid) {
  const parts = oid.split(".").map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    const enc = [v & 0x7f];
    while (v >= 0x80) {
      v >>= 7;
      enc.unshift((v & 0x7f) | 0x80);
    }
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, "0");
  const yy = String(date.getUTCFullYear()).slice(-2);
  const str = `${yy}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTag(0x17, Buffer.from(str, "ascii"));
}

function derName(cn) {
  return derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8(cn))));
}

function encodeIpSan(ip) {
  if (ip.includes(":")) {
    const groups = ip.split("::");
    const left = groups[0] ? groups[0].split(":") : [];
    const right = groups.length === 2 && groups[1] ? groups[1].split(":") : [];
    const zeros = new Array(8 - left.length - right.length).fill("0");
    const full = [...left, ...zeros, ...right];
    const buf = Buffer.alloc(16);
    full.forEach((g, i) => buf.writeUInt16BE(parseInt(g || "0", 16), i * 2));
    return derTag(0x87, buf);
  }
  return derTag(0x87, Buffer.from(ip.split(".").map(Number)));
}

function createSignedCert({
  subjectCn,
  issuerCn,
  issuerPrivateKey,
  serial = 1,
  isCa = false,
  dnsNames = [],
  ipAddresses = [],
  notBefore = new Date(Date.now() - 3600_000),
  notAfter = new Date(Date.now() + 86400_000),
}) {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const algId = derSeq(derOid("1.2.840.10045.4.3.2")); // ecdsa-with-SHA256

  const extensions = [];
  if (isCa) {
    extensions.push(
      derSeq(
        derOid("2.5.29.19"), // basicConstraints
        Buffer.from([0x01, 0x01, 0xff]), // critical = TRUE
        derOctet(derSeq(Buffer.from([0x01, 0x01, 0xff]))), // cA = TRUE
      ),
    );
    extensions.push(
      derSeq(
        derOid("2.5.29.15"), // keyUsage
        Buffer.from([0x01, 0x01, 0xff]),
        derOctet(derTag(0x03, Buffer.from([0x01, 0x06]))), // keyCertSign, cRLSign
      ),
    );
  } else {
    extensions.push(
      derSeq(
        derOid("2.5.29.19"),
        Buffer.from([0x01, 0x01, 0xff]),
        derOctet(derSeq()),
      ),
    );
    const sanItems = [
      ...dnsNames.map((d) => derTag(0x82, Buffer.from(d, "ascii"))),
      ...ipAddresses.map((ip) => encodeIpSan(ip)),
    ];
    if (sanItems.length > 0) {
      extensions.push(
        derSeq(
          derOid("2.5.29.17"), // subjectAltName
          derOctet(derSeq(...sanItems)),
        ),
      );
    }
  }

  const tbs = derSeq(
    derTag(0xa0, derInt(2)), // v3
    derInt(serial),
    algId,
    derName(issuerCn),
    derSeq(derUtcTime(notBefore), derUtcTime(notAfter)),
    derName(subjectCn),
    spkiDer,
    derTag(0xa3, derSeq(...extensions)),
  );

  const signingKey = issuerPrivateKey ?? privateKey;
  const signer = createSign("SHA256");
  signer.update(tbs);
  const sig = signer.sign(signingKey);
  const certDer = derSeq(tbs, algId, derBitString(sig));
  const b64 = certDer.toString("base64").match(/.{1,64}/g).join("\n");
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const derSha256Pin = `SHA256:${createHash("sha256").update(certDer).digest("base64").replace(/=+$/, "")}`;

  return { certPem, certDer, keyPem, privateKey, derSha256Pin, x509: new X509Certificate(certPem) };
}

function createPkiFixture({ ipAddresses = ["127.0.0.1"], dnsNames = [] } = {}) {
  const ca = createSignedCert({
    subjectCn: "Corz Test CA",
    issuerCn: "Corz Test CA",
    serial: 1,
    isCa: true,
  });
  const leaf = createSignedCert({
    subjectCn: ipAddresses[0] ?? dnsNames[0] ?? "mikrotik.local",
    issuerCn: "Corz Test CA",
    issuerPrivateKey: ca.privateKey,
    serial: 2,
    isCa: false,
    ipAddresses,
    dnsNames,
  });
  return { ca, leaf };
}

async function startHttpsMock(t, { keyPem, certPem, handler }) {
  const tlsDataSeen = [];
  const httpRequestsSeen = [];
  const server = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
    httpRequestsSeen.push({
      method: req.method,
      url: req.url,
      authorization: req.headers.authorization ?? null,
    });
    handler(req, res);
  });
  server.on("secureConnection", (socket) => {
    socket.on("data", (chunk) => {
      tlsDataSeen.push(chunk.toString("utf8"));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return {
    port: server.address().port,
    httpRequestsSeen,
    tlsDataSeen,
  };
}

function makeStandardFixtures() {
  return {
    "/system/resource": {
      version: "7.24.7 (long-term)",
      "board-name": "hEX",
      "architecture-name": "mmips",
      platform: "MikroTik",
    },
    "/system/routerboard": {
      routerboard: "true",
      model: "RB750Gr3",
    },
    "/system/identity": {
      name: "MikroTik-Bench",
    },
    "/interface": [
      { ".id": "*1", name: "ether1", type: "ether", running: "true", disabled: "false" },
      { ".id": "*2", name: "bridge", type: "bridge", running: "true", disabled: "false" },
      { ".id": "*3", name: "ether2", type: "ether", running: "false", disabled: "false" },
      { ".id": "*4", name: "ether3", type: "ether", running: "true", disabled: "true" },
      { ".id": "*5", name: "lo", type: "loopback", running: "true", disabled: "false" },
    ],
    "/ip/address": [
      { ".id": "*1", address: "192.168.88.1/24", network: "192.168.88.0", interface: "bridge", disabled: "false", invalid: "false" },
      { ".id": "*2", address: "203.0.113.10/24", network: "203.0.113.0", interface: "ether1", disabled: "false", invalid: "false" },
      { ".id": "*3", address: "10.99.99.1/24", network: "10.99.99.0", interface: "ether2", disabled: "false", invalid: "false" },
      { ".id": "*4", address: "10.88.88.1/24", network: "10.88.88.0", interface: "ether3", disabled: "false", invalid: "false" },
      { ".id": "*5", address: "192.168.77.1/24", network: "192.168.77.0", interface: "bridge", disabled: "true", invalid: "false" },
      { ".id": "*6", address: "192.168.66.1/24", network: "192.168.66.0", interface: "bridge", disabled: "false", invalid: "true" },
      { ".id": "*7", address: "169.254.1.1/16", network: "169.254.0.0", interface: "bridge", disabled: "false", invalid: "false" },
    ],
  };
}

function makeMockRequestFactory(routes, { onRequest } = {}) {
  return ({ host, port, credentials, trustOptions, timeoutMs, signal }) => {
    return async (method, path, opts = {}) => {
      onRequest?.({ method, path, opts, host, port, credentials, trustOptions, timeoutMs, signal });
      if (signal?.aborted || opts?.signal?.aborted) {
        const err = new Error("Operação cancelada por tempo limite.");
        err.name = "AbortError";
        err.code = "TIMEOUT";
        err.probeStatus = "timeout";
        throw err;
      }
      const handler = routes[path];
      if (typeof handler === "function") {
        return handler(method, path, opts);
      }
      if (handler !== undefined) {
        return structuredClone(handler);
      }
      const err = new Error("Resposta HTTP 404 do roteador MikroTik.");
      err.status = 404;
      err.statusCode = 404;
      err.code = "CONNECTION_ERROR";
      err.probeStatus = "error";
      throw err;
    };
  };
}

// --- 1. HTTPS / TLS Transport Security Tests ---

test("TLS: real HTTPS probe succeeds with CA + IP SAN + DER pin, normalizes REST paths and topology", async (t) => {
  const { ca, leaf } = createPkiFixture({ ipAddresses: ["127.0.0.1"] });
  const fixtures = makeStandardFixtures();

  const srv = await startHttpsMock(t, {
    keyPem: leaf.keyPem,
    certPem: leaf.certPem,
    handler(req, res) {
      assert.equal(req.headers.authorization, `Basic ${Buffer.from("corz_ro:bench-secret").toString("base64")}`);
      const subPath = req.url.replace(/^\/rest/, "");
      if (req.url.startsWith("/rest") && fixtures[subPath]) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(fixtures[subPath]));
        return;
      }
      res.writeHead(404);
      res.end("{}");
    },
  });

  const adapter = createMikrotikRouterOsAdapter({ benchHost: "127.0.0.1" });
  const result = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srv.port, model: "RB750Gr3" },
    credentials: { username: "corz_ro", password: "bench-secret" },
    trust: {
      httpsTrustProfile: {
        caPem: ca.certPem,
        sha256Pins: [leaf.derSha256Pin],
        serverName: "127.0.0.1",
      },
    },
    timeoutMs: 2000,
  });

  assert.equal(result.status, "valid");
  assert.equal(result.model, "RB750Gr3");
  assert.equal(result.firmware, "7.24.7 (long-term)");
  assert.equal(result.identity, "MikroTik-Bench");
  assert.deepEqual(result.observedState, {
    lanNetworks: ["192.168.88.0/24", "203.0.113.0/24"],
    wanTargets: ["192.168.88.1", "203.0.113.10", "bridge", "ether1"],
  });
  assert.equal(srv.httpRequestsSeen.length, 5);
});

test("TLS: credentials are never sent when CA is untrusted, SAN mismatches, DER pin mismatches, or pin-only lacks trusted chain", async (t) => {
  const { ca, leaf } = createPkiFixture({ ipAddresses: ["127.0.0.1"] });
  const wrongCa = createPkiFixture({ ipAddresses: ["127.0.0.1"] }).ca;
  const wrongSanPki = createPkiFixture({ ipAddresses: ["192.168.112.99"] });
  const selfSigned = createSignedCert({
    subjectCn: "127.0.0.1",
    issuerCn: "127.0.0.1",
    ipAddresses: ["127.0.0.1"],
  });

  const srvValid = await startHttpsMock(t, {
    keyPem: leaf.keyPem,
    certPem: leaf.certPem,
    handler(_req, res) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    },
  });
  const srvWrongSan = await startHttpsMock(t, {
    keyPem: wrongSanPki.leaf.keyPem,
    certPem: wrongSanPki.leaf.certPem,
    handler(_req, res) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    },
  });
  const srvSelfSigned = await startHttpsMock(t, {
    keyPem: selfSigned.keyPem,
    certPem: selfSigned.certPem,
    handler(_req, res) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    },
  });

  const adapter = createMikrotikRouterOsAdapter();

  // 1. Untrusted CA
  const untrustedRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvValid.port, model: "RB750Gr3" },
    credentials: { username: "corz_ro", password: "top-secret-password" },
    trust: { httpsTrustProfile: { caPem: wrongCa.certPem } },
    timeoutMs: 1500,
  });
  assert.equal(untrustedRes.status, "identity_mismatch");
  assert.equal(srvValid.httpRequestsSeen.length, 0);
  assert.equal(srvValid.tlsDataSeen.join("").includes("top-secret-password"), false);

  // 2. Wrong DER pin even with valid CA
  const badPinRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvValid.port, model: "RB750Gr3" },
    credentials: { username: "corz_ro", password: "top-secret-password" },
    trust: {
      httpsTrustProfile: {
        caPem: ca.certPem,
        sha256Pins: [`SHA256:${"A".repeat(43)}`],
      },
    },
    timeoutMs: 1500,
  });
  assert.equal(badPinRes.status, "identity_mismatch");
  assert.equal(srvValid.httpRequestsSeen.length, 0);
  assert.equal(srvValid.tlsDataSeen.join("").includes("top-secret-password"), false);

  // 3. IP/SAN mismatch even with valid CA
  const badSanRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvWrongSan.port, model: "RB750Gr3" },
    credentials: { username: "corz_ro", password: "top-secret-password" },
    trust: { httpsTrustProfile: { caPem: wrongSanPki.ca.certPem } },
    timeoutMs: 1500,
  });
  assert.equal(badSanRes.status, "identity_mismatch");
  assert.equal(srvWrongSan.httpRequestsSeen.length, 0);
  assert.equal(srvWrongSan.tlsDataSeen.join("").includes("top-secret-password"), false);

  // 4. Pin-only (no caPem) against untrusted self-signed cert MUST still fail chain validation
  const pinOnlyRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvSelfSigned.port, model: "RB750Gr3" },
    credentials: { username: "corz_ro", password: "top-secret-password" },
    trust: { httpsTrustProfile: { sha256Pins: [selfSigned.derSha256Pin] } },
    timeoutMs: 1500,
  });
  assert.equal(pinOnlyRes.status, "identity_mismatch");
  assert.equal(srvSelfSigned.httpRequestsSeen.length, 0);
  assert.equal(srvSelfSigned.tlsDataSeen.join("").includes("top-secret-password"), false);

  // 5. Expired certificate -> identity_mismatch, no credentials sent
  const expiredLeaf = createSignedCert({
    subjectCn: "127.0.0.1",
    issuerCn: "Corz Test CA",
    issuerPrivateKey: ca.privateKey,
    serial: 99,
    ipAddresses: ["127.0.0.1"],
    notBefore: new Date(Date.now() - 7200_000),
    notAfter: new Date(Date.now() - 3600_000),
  });
  const srvExpired = await startHttpsMock(t, {
    keyPem: expiredLeaf.keyPem,
    certPem: expiredLeaf.certPem,
    handler(_req, res) {
      res.writeHead(200);
      res.end("{}");
    },
  });
  const expiredRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvExpired.port, model: "RB750Gr3" },
    credentials: { username: "corz_ro", password: "top-secret-password" },
    trust: { httpsTrustProfile: { caPem: ca.certPem } },
    timeoutMs: 1500,
  });
  assert.equal(expiredRes.status, "identity_mismatch");
  assert.equal(srvExpired.httpRequestsSeen.length, 0);

  // 6. DNS serverName SNI + SAN match vs mismatch
  const dnsPki = createPkiFixture({ ipAddresses: [], dnsNames: ["router.bench.local"] });
  const srvDns = await startHttpsMock(t, {
    keyPem: dnsPki.leaf.keyPem,
    certPem: dnsPki.leaf.certPem,
    handler(req, res) {
      const subPath = req.url.replace(/^\/rest/, "");
      const fixtures = makeStandardFixtures();
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(fixtures[subPath] ?? {}));
    },
  });
  const dnsOk = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvDns.port, model: "RB750Gr3" },
    credentials: { username: "u", password: "p" },
    trust: { httpsTrustProfile: { caPem: dnsPki.ca.certPem, serverName: "router.bench.local" } },
    timeoutMs: 1500,
  });
  assert.equal(dnsOk.status, "valid");

  const dnsBad = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvDns.port, model: "RB750Gr3" },
    credentials: { username: "u", password: "top-secret-password" },
    trust: { httpsTrustProfile: { caPem: dnsPki.ca.certPem, serverName: "other.bench.local" } },
    timeoutMs: 1500,
  });
  assert.equal(dnsBad.status, "identity_mismatch");
  assert.equal(srvDns.httpRequestsSeen.some((r) => r.authorization?.includes("dG9wLXNlY3JldC1wYXNzd29yZA")), false);
});

test("TLS & HTTP: ignores proxy env, rejects redirects, sanitizes HTTP errors, enforces body limit, timeout and abort", async (t) => {
  const { ca, leaf } = createPkiFixture({ ipAddresses: ["127.0.0.1"] });
  const prevHttpsProxy = process.env.HTTPS_PROXY;
  const prevHttpProxy = process.env.HTTP_PROXY;
  process.env.HTTPS_PROXY = "http://127.0.0.1:9";
  process.env.HTTP_PROXY = "http://127.0.0.1:9";
  t.after(() => {
    if (prevHttpsProxy === undefined) delete process.env.HTTPS_PROXY;
    else process.env.HTTPS_PROXY = prevHttpsProxy;
    if (prevHttpProxy === undefined) delete process.env.HTTP_PROXY;
    else process.env.HTTP_PROXY = prevHttpProxy;
  });

  // Redirect server
  let redirectFollows = 0;
  const srvRedirect = await startHttpsMock(t, {
    keyPem: leaf.keyPem,
    certPem: leaf.certPem,
    handler(req, res) {
      if (req.url.includes("redirected")) redirectFollows++;
      res.writeHead(302, { location: `https://127.0.0.1:${srvRedirect.port}/rest/redirected` });
      res.end("redirect-secret-leak");
    },
  });
  const adapter = createMikrotikRouterOsAdapter({ benchHost: "127.0.0.1" });
  const redirRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvRedirect.port, model: "RB750Gr3" },
    credentials: { username: "u", password: "p" },
    trust: { httpsTrustProfile: { caPem: ca.certPem } },
    timeoutMs: 1500,
  });
  assert.equal(redirRes.status, "error");
  assert.equal(redirectFollows, 0);

  // 401 Auth failure with sensitive body
  const srvAuth = await startHttpsMock(t, {
    keyPem: leaf.keyPem,
    certPem: leaf.certPem,
    handler(_req, res) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ detail: "RAW_SECRET_DUMP_401" }));
    },
  });
  const authRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvAuth.port, model: "RB750Gr3" },
    credentials: { username: "u", password: "wrong" },
    trust: { httpsTrustProfile: { caPem: ca.certPem } },
    timeoutMs: 1500,
  });
  assert.equal(authRes.status, "auth_failed");
  assert.equal(authRes.model, null);
  assert.equal(authRes.firmware, null);

  // Oversized response body (> 1 MiB)
  const srvBig = await startHttpsMock(t, {
    keyPem: leaf.keyPem,
    certPem: leaf.certPem,
    handler(_req, res) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ version: "7.24.7 (long-term)", pad: "x".repeat(1200 * 1024) }));
    },
  });
  const bigRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvBig.port, model: "RB750Gr3" },
    credentials: { username: "u", password: "p" },
    trust: { httpsTrustProfile: { caPem: ca.certPem } },
    timeoutMs: 2000,
  });
  assert.equal(bigRes.status, "error");

  // Hung server -> timeout
  const sockets = new Set();
  const srvSlow = await startHttpsMock(t, {
    keyPem: leaf.keyPem,
    certPem: leaf.certPem,
    handler(req, _res) {
      sockets.add(req.socket);
    },
  });
  t.after(() => {
    for (const s of sockets) s.destroy();
  });
  const slowRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvSlow.port, model: "RB750Gr3" },
    credentials: { username: "u", password: "p" },
    trust: { httpsTrustProfile: { caPem: ca.certPem } },
    timeoutMs: 100,
  });
  assert.equal(slowRes.status, "timeout");

  // External AbortSignal
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 50);
  const abortRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srvSlow.port, model: "RB750Gr3" },
    credentials: { username: "u", password: "p" },
    trust: { httpsTrustProfile: { caPem: ca.certPem } },
    timeoutMs: 5000,
    signal: ac.signal,
  });
  assert.equal(abortRes.status, "timeout");
});

test("buildHttpsTrustOptions preserves fail-closed validation", () => {
  assert.throws(() => buildHttpsTrustOptions(null));
  assert.throws(() => buildHttpsTrustOptions({ rejectUnauthorized: false, caPem: "BEGIN CERTIFICATE" }));
  assert.throws(() => buildHttpsTrustOptions({}));
  assert.throws(() => buildHttpsTrustOptions({ sha256Pins: ["invalid"] }));
});

// --- 2. Versions, Model/Alias, Identity & Format Probing ---

test("testConnection handles 7.24.x diagnosis, out-of-line versions, other channel, hEX alias mismatch, and malformed payloads", async () => {
  const trust = { httpsTrustProfile: { caPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" } };
  const creds = { username: "u", password: "p" };

  // 2a. Unapproved 7.24.6 (long-term) -> valid for diagnostics, writes still closed
  {
    const routes = makeStandardFixtures();
    routes["/system/resource"].version = "7.24.6 (long-term)";
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
    });
    const res = await adapter.testConnection({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      credentials: creds,
      trust,
    });
    assert.equal(res.status, "valid");
    assert.equal(res.model, "RB750Gr3");
    assert.equal(res.firmware, "7.24.6 (long-term)");
    assert.deepEqual(
      adapter.supportedActions({
        managementHost: "192.168.112.2",
        model: "RB750Gr3",
        observedModel: res.model,
        firmware: res.firmware,
        observedState: res.observedState,
      }),
      [],
    );
  }

  // 2b. Same numeric version in another channel: 7.24.7 (stable) -> valid diagnosis, writes closed
  {
    const routes = makeStandardFixtures();
    routes["/system/resource"].version = "7.24.7 (stable)";
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
    });
    const res = await adapter.testConnection({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      credentials: creds,
      trust,
    });
    assert.equal(res.status, "valid");
    assert.equal(res.firmware, "7.24.7 (stable)");
    assert.deepEqual(
      adapter.supportedActions({
        managementHost: "192.168.112.2",
        model: "RB750Gr3",
        observedModel: res.model,
        firmware: res.firmware,
        observedState: res.observedState,
      }),
      [],
    );
  }

  // 2c. Version outside 7.24.x line (e.g. 7.16.2 (long-term) or 7.25.0 (stable)) -> unsupported_version with detected firmware
  for (const outVer of ["7.16.2 (long-term)", "7.25.0 (stable)", "6.49.17 (long-term)"]) {
    const routes = makeStandardFixtures();
    routes["/system/resource"].version = outVer;
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
    });
    const res = await adapter.testConnection({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      credentials: creds,
      trust,
    });
    assert.equal(res.status, "unsupported_version", outVer);
    assert.equal(res.model, "RB750Gr3");
    assert.equal(res.firmware, outVer);
  }

  // 2d. Another hardware model sharing commercial board-name "hEX" (e.g. RB750Gr2) or missing routerboard.model
  {
    const routes = makeStandardFixtures();
    routes["/system/routerboard"].model = "RB750Gr2";
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
    });
    const res = await adapter.testConnection({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      credentials: creds,
      trust,
    });
    assert.equal(res.status, "identity_mismatch");
    assert.equal(res.model, "RB750Gr2");

    // Registered as alias "hEX" when device reports real model RB750Gr3 -> identity_mismatch
    const routesReal = makeStandardFixtures();
    const adapterReal = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routesReal),
    });
    const aliasRes = await adapterReal.testConnection({
      target: { host: "192.168.112.2", port: 443, model: "hEX" },
      credentials: creds,
      trust,
    });
    assert.equal(aliasRes.status, "identity_mismatch");
    assert.equal(aliasRes.model, "RB750Gr3");
  }

  // 2e. Invalid formats (missing channel, non-object resource, non-array interface) -> error
  for (const mutate of [
    (r) => { r["/system/resource"].version = "7.24.7"; },
    (r) => { r["/system/resource"].version = "corrupted"; },
    (r) => { r["/system/resource"] = ["not-object"]; },
    (r) => { r["/interface"] = { unexpected: true }; },
    (r) => { r["/ip/address"] = { unexpected: true }; },
  ]) {
    const routes = makeStandardFixtures();
    mutate(routes);
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
    });
    const res = await adapter.testConnection({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      credentials: creds,
      trust,
    });
    assert.equal(res.status, "error");
  }

  // 2f. Management host IP is excluded from observed wanTargets, /32 excluded from lanNetworks
  {
    const routes = makeStandardFixtures();
    routes["/ip/address"].push({
      ".id": "*99",
      address: "192.168.112.2/24",
      interface: "ether1",
      disabled: "false",
      invalid: "false",
    });
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
    });
    const res = await adapter.testConnection({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      credentials: creds,
      trust,
    });
    assert.equal(res.status, "valid");
    assert.equal(res.observedState.wanTargets.includes("192.168.112.2"), false);
    assert.equal(res.observedState.wanTargets.includes("ether1"), true);
  }
});

// --- 3. Qualification & supportedActions (closed by default) ---

test("supportedActions stays closed by default and unlocks only exact bench candidate + complete fresh topology", () => {
  const fullTopology = {
    lanNetworks: ["192.168.88.0/24"],
    wanTargets: ["ether1"],
  };
  const baseCtx = {
    managementHost: "192.168.112.2",
    model: "RB750Gr3",
    observedModel: "RB750Gr3",
    firmware: "7.24.7 (long-term)",
    observedState: fullTopology,
  };

  // Production / default (no benchHost) -> empty
  const prodAdapter = createMikrotikRouterOsAdapter();
  assert.deepEqual(prodAdapter.supportedActions(baseCtx), []);

  // Invalid / non-IP benchHost -> empty
  assert.deepEqual(
    createMikrotikRouterOsAdapter({ benchHost: "mikrotik.local" }).supportedActions({
      ...baseCtx,
      managementHost: "mikrotik.local",
    }),
    [],
  );

  const benchAdapter = createMikrotikRouterOsAdapter({ benchHost: "192.168.112.2" });

  // Exact match + complete topology -> all 3 actions plus the undo of NAT rules
  assert.deepEqual(benchAdapter.supportedActions(baseCtx), [
    "conntrack_clear",
    "port_forward",
    "dmz",
    "port_forward_remove",
    "dmz_remove",
  ]);

  // Different managementHost -> empty
  assert.deepEqual(
    benchAdapter.supportedActions({ ...baseCtx, managementHost: "192.168.112.3" }),
    [],
  );

  // Alias "hEX" without real RB750Gr3 code -> empty
  assert.deepEqual(
    benchAdapter.supportedActions({ ...baseCtx, model: "hEX" }),
    [],
  );
  assert.deepEqual(
    benchAdapter.supportedActions({ ...baseCtx, observedModel: "hEX" }),
    [],
  );
  assert.deepEqual(
    benchAdapter.supportedActions({ ...baseCtx, observedModel: null }),
    [],
  );

  // Wrong patch or wrong channel -> empty
  assert.deepEqual(
    benchAdapter.supportedActions({ ...baseCtx, firmware: "7.24.6 (long-term)" }),
    [],
  );
  assert.deepEqual(
    benchAdapter.supportedActions({ ...baseCtx, firmware: "7.24.7 (stable)" }),
    [],
  );

  // Incomplete / missing fresh topology blocks NAT but keeps conntrack_clear
  assert.deepEqual(
    benchAdapter.supportedActions({ ...baseCtx, observedState: null }),
    ["conntrack_clear"],
  );
  assert.deepEqual(
    benchAdapter.supportedActions({
      ...baseCtx,
      observedState: { lanNetworks: [], wanTargets: ["ether1"] },
    }),
    ["conntrack_clear"],
  );
  assert.deepEqual(
    benchAdapter.supportedActions({
      ...baseCtx,
      observedState: { lanNetworks: ["192.168.88.0/24"], wanTargets: [] },
    }),
    ["conntrack_clear"],
  );
  assert.deepEqual(
    benchAdapter.supportedActions({
      managementHost: "192.168.112.2",
      model: "RB750Gr3",
      observedModel: "RB750Gr3",
      firmware: "7.24.7 (long-term)",
    }),
    ["conntrack_clear"],
  );

  // IPv6 canonical equivalence
  const v6Adapter = createMikrotikRouterOsAdapter({ benchHost: "fd00:20:0:0::1" });
  assert.deepEqual(
    v6Adapter.supportedActions({ ...baseCtx, managementHost: "fd00:20::1" }),
    ["conntrack_clear", "port_forward", "dmz", "port_forward_remove", "dmz_remove"],
  );
});

// --- 4. open(): Reprobe Drift, Action Guard, Close, and Operations Callbacks ---

test("the production bench opt-in allows only conntrack on the exact host and firmware", async () => {
  const host = "192.168.112.2";
  const model = "RB750Gr3";
  const firmware = "7.24.7 (long-term)";
  const executed = [];
  const registry = createAdapterRegistry({
    config: {
      nodeEnv: "production",
      routerMikrotikConntrackBenchHost: host,
      routerMikrotikBenchHost: host,
    },
    mikrotikAdapterFactory: (options) => createMikrotikRouterOsAdapter({
      ...options,
      requestFactory: makeMockRequestFactory(makeStandardFixtures()),
      operationsFactory: () => ({
        readState: async () => ({}),
        execute: async ({ type }) => executed.push(type),
        verify: async () => ({ verified: true }),
      }),
    }),
  });
  const adapter = registry.resolve({ brand: "mikrotik", model, transport: "https" });
  const diagnosis = {
    managementHost: host,
    model,
    observedModel: model,
    firmware,
    observedState: { lanNetworks: ["192.168.88.0/24"], wanTargets: ["ether1"] },
  };
  assert.deepEqual(adapter.supportedActions(diagnosis), ["conntrack_clear"]);
  assert.deepEqual(adapter.supportedActions({ ...diagnosis, managementHost: "192.168.112.3" }), []);
  assert.deepEqual(adapter.supportedActions({ ...diagnosis, observedModel: "RB760iGS" }), []);
  assert.deepEqual(adapter.supportedActions({ ...diagnosis, firmware: "7.24.8 (long-term)" }), []);
  assert.deepEqual(adapter.supportedActions({ ...diagnosis, firmware: "7.24.7 (stable)" }), []);
  assert.deepEqual(
    adapter.supportedActions({
      managementHost: host,
      model,
      observedModel: model,
      firmware,
      connectionStatus: "valid",
      availableActions: ["conntrack_clear", "port_forward", "dmz"],
    }),
    ["conntrack_clear"],
  );

  const handle = await adapter.open({
    target: { host, model, port: 443 },
    expectedProfile: { model, firmware },
    credentials: { username: "u", password: "p" },
    trust: { httpsTrustProfile: { caPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" } },
  });
  for (const type of ["port_forward", "dmz"]) {
    await assert.rejects(
      () => handle.readState({ type }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
    await assert.rejects(
      () => handle.execute({ type }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
  }
  await handle.readState({ type: "conntrack_clear" });
  await handle.execute({ type: "conntrack_clear" });
  assert.deepEqual(executed, ["conntrack_clear"]);
  await handle.close();
});

test("the production NAT bench opt-in allows port forward, DMZ and conntrack on the exact host and firmware", async () => {
  const host = "192.168.112.2";
  const model = "RB750Gr3";
  const firmware = "7.24.7 (long-term)";
  const topology = { lanNetworks: ["192.168.88.0/24"], wanTargets: ["ether1"] };
  const executed = [];
  const makeRegistry = (config) =>
    createAdapterRegistry({
      config,
      mikrotikAdapterFactory: (options) => createMikrotikRouterOsAdapter({
        ...options,
        requestFactory: makeMockRequestFactory(makeStandardFixtures()),
        operationsFactory: () => ({
          readState: async () => ({ ...topology }),
          execute: async ({ type }) => executed.push(type),
          verify: async () => ({ verified: true }),
        }),
      }),
    });
  const diagnosis = {
    managementHost: host,
    model,
    observedModel: model,
    firmware,
    observedState: topology,
  };

  // The conntrack-only opt-in on the same IP must not hide the NAT actions.
  const adapter = makeRegistry({
    nodeEnv: "production",
    routerMikrotikNatBenchHost: host,
    routerMikrotikConntrackBenchHost: host,
  }).resolve({ brand: "mikrotik", model, transport: "https" });
  assert.deepEqual(adapter.supportedActions(diagnosis), [
    "conntrack_clear",
    "port_forward",
    "dmz",
    "port_forward_remove",
    "dmz_remove",
  ]);
  assert.deepEqual(adapter.supportedActions({ ...diagnosis, managementHost: "192.168.112.3" }), []);
  assert.deepEqual(adapter.supportedActions({ ...diagnosis, observedModel: "RB760iGS" }), []);
  assert.deepEqual(adapter.supportedActions({ ...diagnosis, firmware: "7.24.8 (long-term)" }), []);
  assert.deepEqual(
    adapter.supportedActions({ ...diagnosis, observedState: { lanNetworks: [], wanTargets: ["ether1"] } }),
    ["conntrack_clear"],
  );

  // A different conntrack-only host keeps its narrower scope.
  const split = makeRegistry({
    nodeEnv: "production",
    routerMikrotikNatBenchHost: host,
    routerMikrotikConntrackBenchHost: "192.168.112.3",
  }).resolve({ brand: "mikrotik", model, transport: "https" });
  assert.deepEqual(split.supportedActions({ ...diagnosis, managementHost: "192.168.112.3" }), ["conntrack_clear"]);

  // Without any opt-in, production stays closed.
  const closed = makeRegistry({ nodeEnv: "production", routerMikrotikBenchHost: host })
    .resolve({ brand: "mikrotik", model, transport: "https" });
  assert.deepEqual(closed.supportedActions(diagnosis), []);

  const handle = await adapter.open({
    target: { host, model, port: 443 },
    expectedProfile: { model, firmware },
    credentials: { username: "u", password: "p" },
    trust: { httpsTrustProfile: { caPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" } },
  });
  for (const type of ["port_forward", "dmz", "conntrack_clear"]) {
    await handle.readState({ type });
    await handle.execute({ type });
  }
  assert.deepEqual(executed, ["port_forward", "dmz", "conntrack_clear"]);
  await handle.close();
});

test("approved profile: RB750Gr3 on 7.24.7 (long-term) publishes the actions in production on any IP, without bench variables", async () => {
  const ALL = ["conntrack_clear", "port_forward", "dmz", "port_forward_remove", "dmz_remove"];
  assert.deepEqual(
    MIKROTIK_APPROVED_PROFILES.map(({ model, version, channel, actions }) => ({
      model,
      version,
      channel,
      actions: [...actions],
    })),
    [{ model: "RB750Gr3", version: "7.24.7", channel: "long-term", actions: ALL }],
  );
  assert.ok(Object.isFrozen(MIKROTIK_APPROVED_PROFILES));
  assert.ok(Object.isFrozen(MIKROTIK_APPROVED_PROFILES[0]));

  const topology = { lanNetworks: ["192.168.88.0/24"], wanTargets: ["ether1"] };
  const executed = [];
  // Produção sem nenhuma variável de bancada: registro e adaptador reais.
  const adapter = createAdapterRegistry({
    config: { nodeEnv: "production" },
    mikrotikAdapterFactory: (options) =>
      createRealMikrotikRouterOsAdapter({
        ...options,
        requestFactory: makeMockRequestFactory(makeStandardFixtures()),
        operationsFactory: () => ({
          readState: async () => ({ ...topology }),
          execute: async ({ type }) => executed.push(type),
          verify: async () => ({ verified: true }),
        }),
      }),
  }).resolve({ brand: "mikrotik", model: "RB750Gr3", transport: "https" });

  const diagnosis = {
    managementHost: "192.168.112.2",
    model: "RB750Gr3",
    observedModel: "RB750Gr3",
    firmware: "7.24.7 (long-term)",
    observedState: topology,
  };
  for (const managementHost of ["192.168.112.2", "10.20.30.40", "fd00:20::1"]) {
    assert.deepEqual(adapter.supportedActions({ ...diagnosis, managementHost }), ALL, managementHost);
  }

  // Topologia incompleta mantém só a limpeza de conntrack.
  assert.deepEqual(
    adapter.supportedActions({ ...diagnosis, observedState: { lanNetworks: [], wanTargets: ["ether1"] } }),
    ["conntrack_clear"],
  );
  assert.deepEqual(adapter.supportedActions({ ...diagnosis, observedState: null }), ["conntrack_clear"]);

  // Leitura persistida: só o que o último diagnóstico publicou, e nada sem teste válido.
  const persisted = { ...diagnosis, connectionStatus: "valid" };
  delete persisted.observedState;
  assert.deepEqual(
    adapter.supportedActions({ ...persisted, availableActions: ["conntrack_clear", "port_forward", "dmz"] }),
    ALL,
  );
  assert.deepEqual(adapter.supportedActions({ ...persisted, availableActions: ["conntrack_clear"] }), [
    "conntrack_clear",
  ]);
  assert.deepEqual(
    adapter.supportedActions({
      ...persisted,
      connectionStatus: "untested",
      availableActions: ["conntrack_clear", "port_forward", "dmz"],
    }),
    [],
  );

  // Fora do perfil exato nada é publicado, em nenhum IP.
  for (const change of [
    { firmware: "7.24.6 (long-term)" },
    { firmware: "7.24.8 (long-term)" },
    { firmware: "7.24.7 (stable)" },
    { firmware: "7.24.7rc1 (long-term)" },
    { firmware: "7.25 (stable)" },
    { firmware: null },
    { model: "hEX" },
    { observedModel: "hEX" },
    { observedModel: "RB760iGS" },
    { observedModel: null },
    { managementHost: "mikrotik.local" },
  ]) {
    assert.deepEqual(adapter.supportedActions({ ...diagnosis, ...change }), [], JSON.stringify(change));
  }

  const handle = await adapter.open({
    target: { host: "10.20.30.40", model: "RB750Gr3", port: 443 },
    expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
    credentials: { username: "u", password: "p" },
    trust: { httpsTrustProfile: { caPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" } },
  });
  for (const type of ["port_forward", "dmz", "conntrack_clear"]) {
    await handle.readState({ type });
    await handle.execute({ type });
  }
  assert.deepEqual(executed, ["port_forward", "dmz", "conntrack_clear"]);
  await handle.close();
});

test("open reprobes before handle, rejects observed profile drift with ROUTER_PROFILE_CHANGED, and distinguishes probe failures", async () => {
  const trust = { httpsTrustProfile: { caPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" } };
  const creds = { username: "u", password: "p" };
  let opsFactoryCalled = 0;

  // 4a. Observed firmware drift -> ROUTER_PROFILE_CHANGED, preSend: true, before operationsFactory
  {
    const routes = makeStandardFixtures();
    routes["/system/resource"].version = "7.24.8 (long-term)";
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
      operationsFactory: () => {
        opsFactoryCalled++;
        return { readState: async () => ({}), execute: async () => ({}), verify: async () => ({ verified: true }) };
      },
    });
    await assert.rejects(
      () =>
        adapter.open({
          target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
          expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
          credentials: creds,
          trust,
        }),
      (err) => err.code === "ROUTER_PROFILE_CHANGED" && err.preSend === true,
    );
    assert.equal(opsFactoryCalled, 0);
  }

  // 4b. Observed model drift -> ROUTER_PROFILE_CHANGED, preSend: true
  {
    const routes = makeStandardFixtures();
    routes["/system/routerboard"].model = "RB5009";
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
      operationsFactory: () => {
        opsFactoryCalled++;
        return { readState: async () => ({}), execute: async () => ({}), verify: async () => ({ verified: true }) };
      },
    });
    await assert.rejects(
      () =>
        adapter.open({
          target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
          expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
          credentials: creds,
          trust,
        }),
      (err) => err.code === "ROUTER_PROFILE_CHANGED" && err.preSend === true,
    );
    assert.equal(opsFactoryCalled, 0);
  }

  // 4c. Probe timeout/auth failure must NOT accuse ROUTER_PROFILE_CHANGED
  {
    const ac = new AbortController();
    ac.abort();
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(makeStandardFixtures()),
      operationsFactory: () => ({}),
    });
    await assert.rejects(
      () =>
        adapter.open({
          target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
          expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
          credentials: creds,
          trust,
          signal: ac.signal,
        }),
      (err) => err.code === "TIMEOUT" && err.preSend === true,
    );
  }
});

test("open wires B callbacks over real HTTPS, enforces action guards and close semantics", async (t) => {
  const { ca, leaf } = createPkiFixture({ ipAddresses: ["127.0.0.1"] });
  const fixtures = makeStandardFixtures();
  const requestsLog = [];

  const srv = await startHttpsMock(t, {
    keyPem: leaf.keyPem,
    certPem: leaf.certPem,
    handler(req, res) {
      requestsLog.push(`${req.method} ${req.url}`);
      const subPath = req.url.replace(/^\/rest/, "");
      if (req.method === "DELETE" && subPath === "/ip/firewall/connection/*1") {
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.method === "GET" && fixtures[subPath]) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(fixtures[subPath]));
        return;
      }
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "SENSITIVE_INTERNAL_TEXT" }));
    },
  });

  let capturedDeps = null;
  let executedActions = [];
  const adapter = createMikrotikRouterOsAdapter({
    benchHost: "127.0.0.1",
    operationsFactory(deps) {
      capturedDeps = deps;
      return {
        async readState() {
          const topo = await deps.observeTopology();
          return { ...topo, portForwards: [], dmz: { enabled: false } };
        },
        async execute(action) {
          executedActions.push(action);
          const delRes = await deps.request("DELETE", "/ip/firewall/connection/*1");
          assert.equal(delRes, null);
          return { clearedCount: 1 };
        },
        async verify() {
          return { verified: true };
        },
      };
    },
  });

  const handle = await adapter.open({
    target: { host: "127.0.0.1", port: srv.port, model: "RB750Gr3" },
    expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
    credentials: { username: "corz_ro", password: "secret" },
    trust: { httpsTrustProfile: { caPem: ca.certPem } },
    timeoutMs: 2000,
  });

  // O IP e a porta de gerência do alvo chegam às operações (a DMZ depende
  // deles para manter a porta do painel fora da regra de DMZ).
  assert.equal(capturedDeps.managementHost, "127.0.0.1");
  assert.equal(capturedDeps.managementPort, srv.port);

  const state = await handle.readState({});
  assert.deepEqual(state.lanNetworks, ["192.168.88.0/24", "203.0.113.0/24"]);

  const execRes = await handle.execute({ type: "conntrack_clear", parameters: {} });
  assert.deepEqual(execRes, { clearedCount: 1 });
  assert.equal(executedActions.length, 1);

  const verRes = await handle.verify({});
  assert.deepEqual(verRes, { verified: true });

  // Sanitized HTTP error on 400 (must not leak SENSITIVE_INTERNAL_TEXT)
  await assert.rejects(
    () => capturedDeps.request("GET", "/ip/invalid"),
    (err) => err.status === 400 && !err.message.includes("SENSITIVE_INTERNAL_TEXT"),
  );

  // Unknown action rejected by A before reaching B
  await assert.rejects(
    () => handle.execute({ type: "unknown_action" }),
    (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
  );
  assert.equal(executedActions.length, 1);

  // Close prevents further handle and B dependency calls
  await handle.close();
  await assert.rejects(() => handle.readState({}), (err) => err.preSend === true);
  await assert.rejects(() => handle.execute({ type: "conntrack_clear" }), (err) => err.preSend === true);
  await assert.rejects(() => handle.verify({}), (err) => err.preSend === true);
  await assert.rejects(() => capturedDeps.request("GET", "/system/resource"), (err) => err.preSend === true);
});

test("open blocks NAT execute when topology is incomplete and blocks all execute in production (no benchHost)", async () => {
  const trust = { httpsTrustProfile: { caPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" } };
  const creds = { username: "u", password: "p" };

  // Incomplete topology (no IPv4 addresses) -> conntrack_clear allowed, port_forward/dmz blocked
  {
    const routes = makeStandardFixtures();
    routes["/ip/address"] = [];
    let executeCount = 0;
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
      operationsFactory: () => ({
        readState: async () => ({ lanNetworks: [], wanTargets: ["ether1"] }),
        execute: async () => {
          executeCount++;
          return { ok: true };
        },
        verify: async () => ({ verified: true }),
      }),
    });
    const handle = await adapter.open({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
      credentials: creds,
      trust,
    });
    await assert.rejects(
      () => handle.execute({ type: "port_forward", parameters: {} }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
    await assert.rejects(
      () => handle.execute({ type: "dmz", parameters: {} }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
    assert.equal(executeCount, 0);
    await handle.execute({ type: "conntrack_clear", parameters: {} });
    assert.equal(executeCount, 1);
    await handle.close();
  }

  // Production adapter (no benchHost) -> all execute blocked
  {
    let executeCount = 0;
    const adapter = createMikrotikRouterOsAdapter({
      requestFactory: makeMockRequestFactory(makeStandardFixtures()),
      operationsFactory: () => ({
        readState: async () => ({}),
        execute: async () => {
          executeCount++;
          return { ok: true };
        },
        verify: async () => ({ verified: true }),
      }),
    });
    const handle = await adapter.open({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
      credentials: creds,
      trust,
    });
    await assert.rejects(
      () => handle.execute({ type: "conntrack_clear", parameters: {} }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
    assert.equal(executeCount, 0);
    await handle.close();
  }

  // Default lazy-import of module B resolves real operations handle; incomplete operationsFactory fails closed with preSend: true
  {
    const adapterDefaultB = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(makeStandardFixtures()),
    });
    const defaultHandle = await adapterDefaultB.open({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
      credentials: creds,
      trust,
    });
    assert.equal(typeof defaultHandle.readState, "function");
    assert.equal(typeof defaultHandle.execute, "function");
    assert.equal(typeof defaultHandle.verify, "function");
    await defaultHandle.close();

    const adapterIncomplete = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(makeStandardFixtures()),
      operationsFactory: () => ({}),
    });
    await assert.rejects(
      () =>
        adapterIncomplete.open({
          target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
          expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
          credentials: creds,
          trust,
        }),
      (err) => err.code === "UNSUPPORTED_VERSION" && err.preSend === true,
    );
  }
});

test("testConnection returns no_route on refused port and unsupported_version on SSH trust", async (t) => {
  const { ca, leaf } = createPkiFixture({ ipAddresses: ["127.0.0.1"] });
  const srv = await startHttpsMock(t, {
    keyPem: leaf.keyPem,
    certPem: leaf.certPem,
    handler(_req, res) {
      res.writeHead(200);
      res.end("{}");
    },
  });
  // Capture closed port by finding an ephemeral port and closing server before connecting
  const closedServer = https.createServer({ key: leaf.keyPem, cert: leaf.certPem });
  await new Promise((r) => closedServer.listen(0, "127.0.0.1", r));
  const closedPort = closedServer.address().port;
  await new Promise((r) => closedServer.close(r));

  const adapter = createMikrotikRouterOsAdapter();
  const noRouteRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: closedPort, model: "RB750Gr3" },
    credentials: { username: "u", password: "p" },
    trust: { httpsTrustProfile: { caPem: ca.certPem } },
    timeoutMs: 1500,
  });
  assert.equal(noRouteRes.status, "no_route");

  const sshRes = await adapter.testConnection({
    target: { host: "127.0.0.1", port: srv.port, model: "RB750Gr3" },
    credentials: { username: "u", password: "p" },
    trust: { sshHostFingerprint: `SHA256:${"A".repeat(43)}` },
  });
  assert.equal(sshRes.status, "unsupported_version");
});

// --- 5. Close Review & Contract Regressions ---

test("client rejects non-literal host and invalid port before creating any request (no localhost/DNS/default fallback)", async (t) => {
  const { ca, leaf } = createPkiFixture({ ipAddresses: ["127.0.0.1"], dnsNames: ["localhost"] });
  let hits = 0;
  const srv = await startHttpsMock(t, {
    keyPem: leaf.keyPem,
    certPem: leaf.certPem,
    handler(_req, res) {
      hits++;
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    },
  });
  const trustOptions = buildHttpsTrustOptions({ caPem: ca.certPem });
  const credentials = { username: "u", password: "p" };

  for (const badHost of [
    undefined,
    null,
    "",
    "   ",
    "localhost",
    "router.bench.local",
    "https://127.0.0.1",
    `127.0.0.1:${srv.port}`,
    "[::1]",
    " 127.0.0.1",
    "127.0.0.1/32",
  ]) {
    assert.throws(
      () =>
        createMikrotikRestClient({
          host: badHost,
          port: srv.port,
          credentials,
          trustOptions,
        }),
      (err) => err?.code === "CONNECTION_ERROR" && err?.probeStatus === "error",
      `Expected badHost=${String(badHost)} to throw`,
    );
  }

  for (const badPort of [undefined, null, "", "443", 0, -1, 65536, 443.5, NaN]) {
    assert.throws(
      () =>
        createMikrotikRestClient({
          host: "127.0.0.1",
          port: badPort,
          credentials,
          trustOptions,
        }),
      (err) => err?.code === "CONNECTION_ERROR" && err?.probeStatus === "error",
      `Expected badPort=${String(badPort)} to throw`,
    );
  }

  // Adapter open() also fails closed with preSend: true for invalid host/port
  const adapter = createMikrotikRouterOsAdapter({ benchHost: "127.0.0.1" });
  await assert.rejects(
    () =>
      adapter.open({
        target: { host: "localhost", port: srv.port, model: "RB750Gr3" },
        expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
        credentials,
        trust: { httpsTrustProfile: { caPem: ca.certPem } },
      }),
    (err) => err?.preSend === true && err?.code === "CONNECTION_ERROR",
  );
  await assert.rejects(
    () =>
      adapter.open({
        target: { host: "127.0.0.1", port: undefined, model: "RB750Gr3" },
        expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
        credentials,
        trust: { httpsTrustProfile: { caPem: ca.certPem } },
      }),
    (err) => err?.preSend === true && err?.code === "CONNECTION_ERROR",
  );
  assert.equal(hits, 0);
});

test("supportedActions without fresh observedState intersects persisted availableActions without restoring NAT", () => {
  const benchAdapter = createMikrotikRouterOsAdapter({ benchHost: "192.168.112.2" });
  const basePersisted = {
    managementHost: "192.168.112.2",
    model: "RB750Gr3",
    observedModel: "RB750Gr3",
    firmware: "7.24.7 (long-term)",
    connectionStatus: "valid",
  };

  assert.deepEqual(
    benchAdapter.supportedActions({ ...basePersisted, availableActions: [] }),
    [],
  );
  assert.deepEqual(
    benchAdapter.supportedActions({ ...basePersisted, availableActions: ["conntrack_clear"] }),
    ["conntrack_clear"],
  );
  assert.deepEqual(
    benchAdapter.supportedActions({
      ...basePersisted,
      availableActions: ["conntrack_clear", "port_forward", "unknown_extra"],
    }),
    ["conntrack_clear", "port_forward", "port_forward_remove"],
  );
  assert.deepEqual(
    benchAdapter.supportedActions({
      ...basePersisted,
      availableActions: ["conntrack_clear", "port_forward", "dmz"],
    }),
    ["conntrack_clear", "port_forward", "dmz", "port_forward_remove", "dmz_remove"],
  );
  // O desfazer nunca aparece sozinho: sem a criação correspondente persistida, fica fechado.
  assert.deepEqual(
    benchAdapter.supportedActions({
      ...basePersisted,
      availableActions: ["conntrack_clear", "port_forward_remove", "dmz_remove"],
    }),
    ["conntrack_clear"],
  );
  assert.deepEqual(
    benchAdapter.supportedActions({
      ...basePersisted,
      connectionStatus: "untested",
      availableActions: ["conntrack_clear", "port_forward", "dmz"],
    }),
    [],
  );
  assert.deepEqual(
    benchAdapter.supportedActions(basePersisted),
    ["conntrack_clear"],
  );
});

test("open requires expectedProfile with both model and firmware, rejects missing/non-MikroTik identity with IDENTITY_MISMATCH (no drift), and rejects lost capability in readState before dispatched_at", async () => {
  const trust = { httpsTrustProfile: { caPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" } };
  const creds = { username: "u", password: "p" };

  // 1. Missing or partial expectedProfile fails closed before probing or opening operations
  let probeHits = 0;
  let opsHits = 0;
  const strictAdapter = createMikrotikRouterOsAdapter({
    benchHost: "192.168.112.2",
    requestFactory: makeMockRequestFactory(makeStandardFixtures(), {
      onRequest: () => {
        probeHits++;
      },
    }),
    operationsFactory: () => {
      opsHits++;
      return { readState: async () => ({}), execute: async () => ({}), verify: async () => ({ verified: true }) };
    },
  });

  for (const badProfile of [
    undefined,
    null,
    {},
    { model: "RB750Gr3" },
    { firmware: "7.24.7 (long-term)" },
    { model: "", firmware: "7.24.7 (long-term)" },
    { model: "RB750Gr3", firmware: "   " },
  ]) {
    await assert.rejects(
      () =>
        strictAdapter.open({
          target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
          expectedProfile: badProfile,
          credentials: creds,
          trust,
        }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
  }
  assert.equal(probeHits, 0);
  assert.equal(opsHits, 0);

  // 2. Missing routerboard.model (with same OR different version) -> IDENTITY_MISMATCH, NOT ROUTER_PROFILE_CHANGED, no raw leak
  for (const version of ["7.24.7 (long-term)", "7.24.8 (long-term)"]) {
    const routes = makeStandardFixtures();
    routes["/system/resource"].version = version;
    delete routes["/system/routerboard"].model;
    routes["/system/identity"].name = "SECRET-RAW-ROUTER-ID";
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
      operationsFactory: () => ({}),
    });
    await assert.rejects(
      () =>
        adapter.open({
          target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
          expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
          credentials: creds,
          trust,
        }),
      (err) =>
        err.code === "IDENTITY_MISMATCH" &&
        err.status === 502 &&
        err.preSend === true &&
        !err.message.includes("SECRET-RAW-ROUTER-ID") &&
        !err.message.includes("7.24.8"),
    );
  }

  // 3. Non-MikroTik or missing platform -> IDENTITY_MISMATCH, NOT ROUTER_PROFILE_CHANGED
  for (const platformVal of [undefined, "", "OpenWrt"]) {
    const routes = makeStandardFixtures();
    if (platformVal === undefined) delete routes["/system/resource"].platform;
    else routes["/system/resource"].platform = platformVal;
    routes["/system/resource"].version = "7.24.8 (long-term)";
    routes["/system/routerboard"].model = "RB5009";
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
      operationsFactory: () => ({}),
    });
    await assert.rejects(
      () =>
        adapter.open({
          target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
          expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
          credentials: creds,
          trust,
        }),
      (err) => err.code === "IDENTITY_MISMATCH" && err.status === 502 && err.preSend === true,
    );
  }

  // 4. Fresh diagnosis/capability lost action -> rejected in readState (before dispatched_at / execute)
  {
    const routes = makeStandardFixtures();
    routes["/ip/address"] = [];
    let opsReadCalls = 0;
    let opsExecCalls = 0;
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(routes),
      operationsFactory: () => ({
        readState: async () => {
          opsReadCalls++;
          return { lanNetworks: ["192.168.88.0/24"], wanTargets: ["ether1"], portForwards: [], dmz: {} };
        },
        execute: async () => {
          opsExecCalls++;
          return { ok: true };
        },
        verify: async () => ({ verified: true }),
      }),
    });
    const handle = await adapter.open({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
      credentials: creds,
      trust,
    });
    await assert.rejects(
      () => handle.readState({ type: "port_forward", parameters: {} }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
    await assert.rejects(
      () => handle.readState({ type: "dmz", parameters: {} }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
    assert.equal(opsReadCalls, 0);
    assert.equal(opsExecCalls, 0);
    await handle.close();
  }

  // 5. Production adapter (no benchHost) rejects even conntrack_clear in readState (before dispatched_at)
  {
    let opsReadCalls = 0;
    const prodAdapter = createMikrotikRouterOsAdapter({
      requestFactory: makeMockRequestFactory(makeStandardFixtures()),
      operationsFactory: () => ({
        readState: async () => {
          opsReadCalls++;
          return {};
        },
        execute: async () => ({ ok: true }),
        verify: async () => ({ verified: true }),
      }),
    });
    const handle = await prodAdapter.open({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
      credentials: creds,
      trust,
    });
    await assert.rejects(
      () => handle.readState({ type: "conntrack_clear", parameters: {} }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
    assert.equal(opsReadCalls, 0);
    await handle.close();
  }

  // 6. Auth failure and TLS mismatch on open() never accuse ROUTER_PROFILE_CHANGED
  for (const probeCode of ["AUTH_FAILED", "IDENTITY_MISMATCH"]) {
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: () => async () => {
        const err = new Error("transport failure");
        err.code = probeCode;
        err.probeStatus = probeCode.toLowerCase();
        throw err;
      },
      operationsFactory: () => ({}),
    });
    await assert.rejects(
      () =>
        adapter.open({
          target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
          expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
          credentials: creds,
          trust,
        }),
      (err) => err.code === probeCode && err.preSend === true,
    );
  }

  // 7. ops.readState returning lost topology revokes NAT action before dispatched_at and blocks subsequent execute
  {
    let execCalls = 0;
    const adapter = createMikrotikRouterOsAdapter({
      benchHost: "192.168.112.2",
      requestFactory: makeMockRequestFactory(makeStandardFixtures()),
      operationsFactory: () => ({
        readState: async () => ({ lanNetworks: [], wanTargets: ["ether1"], portForwards: [], dmz: {} }),
        execute: async () => {
          execCalls++;
          return { ok: true };
        },
        verify: async () => ({ verified: true }),
      }),
    });
    const handle = await adapter.open({
      target: { host: "192.168.112.2", port: 443, model: "RB750Gr3" },
      expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
      credentials: creds,
      trust,
    });
    await assert.rejects(
      () => handle.readState({ type: "port_forward", parameters: {} }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
    await assert.rejects(
      () => handle.execute({ type: "port_forward", parameters: {} }),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
    );
    assert.equal(execCalls, 0);
    await handle.close();
  }
});
