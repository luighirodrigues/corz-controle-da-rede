import { createHash, timingSafeEqual } from "node:crypto";
import { StringDecoder } from "node:string_decoder";

// Canal com a MDCLI do Huawei AR280, medido no equipamento real
// (V600R026C00SPC100B529, 28/12/2026):
// - `exec` fecha com código 255 e sem saída; só o `shell` interativo responde;
// - cada resposta começa com o eco do comando e termina em "[usuario@nome]" + "MDCLI> ";
// - sem terminal livre (8 no total), o login passa e o shell fecha antes do prompt.
//
// O canal só envia linhas de uma lista fechada. Sem `writable`, apenas consultas `display`.
// Com `writable`, só o necessário para as ações do painel, e só em regras "corz-panel:".
const MAX_OUTPUT_BYTES = 256 * 1024;
const TERMINAL = Object.freeze({ term: "vt100", cols: 512, rows: 1000 });
const PROMPT_END = "MDCLI> ";
// Contexto ("usuario@nome", com "(gl)"/"(x)"/"*" nas vistas) e caminho da vista atual.
const PROMPTS = /(?:^|\n)\[([^\]\n]*)\]([^\n]*)\nMDCLI> /g;
const QUESTION = /\[Y\(yes\)[^\n]*\]:\s*$/;
const PAGER = /[ \t]*---- More ----$/;
// Um único comando de consulta, sem espaço extra, quebra de linha ou "?" (ajuda interativa).
const READ_COMMAND = /^display [A-Za-z0-9/:._="[\]-]+$/;

export class SshCommandError extends Error {
  constructor(probeStatus, message, code = probeStatus?.toUpperCase?.() ?? "CONNECTION_ERROR") {
    super(message);
    this.name = "SshCommandError";
    this.probeStatus = probeStatus;
    this.code = code;
  }
}

const RULE_NAME = "corz-panel:[A-Za-z0-9:;._-]{1,53}";
const ACTION_COMMANDS = [
  /^(?:edit-config|nat-server server-mappings|global|inside|global-port|inside-port|quit)$/,
  /^(?:reverse-enable false|commit|discard|return|emit)$/,
  /^(?:get-config|source|ipv4-session-verbose|query-condition|reset-ipv4-session)$/,
  /^(?:candidate|running|startup) \[null\]$/,
  new RegExp(`^server-mapping name ${RULE_NAME}$`),
  new RegExp(`^remove server-mapping\\[name="${RULE_NAME}"\\]$`),
  /^protocol (?:tcp|udp)$/,
  /^interface-name [A-Za-z][A-Za-z0-9/.-]{0,62}$/,
  /^start-ip \d{1,3}(?:\.\d{1,3}){3}$/,
  /^(?:start-port|session-number) [1-9]\d{0,4}$/,
];
const TERMINAL_CLOSED = "O equipamento encerrou o terminal SSH; pode não haver sessão livre.";
// O equipamento recusou a linha, mas o terminal continua utilizável (dá para descartar).
export class MdcliRejectedError extends SshCommandError {
  constructor(command, detail) {
    super("error", "O equipamento recusou o comando.", "COMMAND_REJECTED");
    this.name = "MdcliRejectedError";
    this.command = command;
    this.detail = String(detail ?? "").slice(0, 200);
  }
}

const timeoutError = (message) => new SshCommandError("timeout", message, "TIMEOUT");
const protocolError = (message) => new SshCommandError("error", message, "CONNECTION_ERROR");

function fingerprintMatches(rawHostKey, expectedFingerprint) {
  if (!Buffer.isBuffer(rawHostKey) || rawHostKey.length === 0) return false;
  const actual = `SHA256:${createHash("sha256").update(rawHostKey).digest("base64").replace(/=+$/, "")}`;
  const left = Buffer.from(actual);
  const right = Buffer.from(expectedFingerprint);
  return left.length === right.length && timingSafeEqual(left, right);
}

function classifySshError(error, { hostMismatch, timedOut }) {
  if (hostMismatch) return "identity_mismatch";
  if (timedOut || error?.code === "ETIMEDOUT" || /Timed out/i.test(error?.message ?? "")) {
    return "timeout";
  }
  if (error?.level === "client-authentication") return "auth_failed";
  if (["EHOSTUNREACH", "ENETUNREACH", "ECONNREFUSED", "ECONNRESET", "ENOTFOUND"].includes(error?.code)) {
    return "no_route";
  }
  return "error";
}

function destroyQuietly(client) {
  try {
    client.destroy();
  } catch {}
}

function connectSsh({ sshClientFactory, host, port, username, password, expectedFingerprint, timeoutMs, signal }) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      return reject(timeoutError("Conexão SSH cancelada por tempo limite."));
    }
    const client = sshClientFactory();
    let settled = false;
    let hostMismatch = false;
    let timedOut = false;

    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onTimeout);
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      destroyQuietly(client);
      const probeStatus = classifySshError(err, { hostMismatch, timedOut });
      reject(
        new SshCommandError(
          probeStatus,
          probeStatus === "timeout"
            ? "Tempo limite esgotado na conexão SSH."
            : `Falha na sessão SSH (${probeStatus}).`,
        ),
      );
    };
    const onTimeout = () => {
      timedOut = true;
      fail(new Error("Timed out"));
    };
    const timer = setTimeout(onTimeout, timeoutMs);
    timer.unref?.();
    signal?.addEventListener("abort", onTimeout, { once: true });

    // O ouvinte de erro continua depois do "ready": sem ele, uma queda da conexão
    // derrubaria o processo do painel. A falha chega à leitura pelo fechamento do canal.
    client.on("error", fail);
    client.once("ready", () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(client);
    });
    client.connect({
      host,
      port,
      username,
      password,
      readyTimeout: timeoutMs,
      tryKeyboard: false,
      hostVerifier: (rawKey) => {
        const ok = fingerprintMatches(rawKey, expectedFingerprint);
        if (!ok) hostMismatch = true;
        return ok;
      },
    });
  });
}

// `attach` roda dentro do callback: com o terminal lotado, o fechamento pode chegar no
// mesmo pacote da abertura e se perderia se os ouvintes fossem ligados depois.
function openShell(client, timeoutMs, signal, attach) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(timeoutError("Tempo limite esgotado na leitura SSH."));
    const onTimeout = () => {
      cleanup();
      reject(timeoutError("Tempo limite esgotado ao abrir o terminal SSH."));
    };
    const timer = setTimeout(onTimeout, timeoutMs);
    timer.unref?.();
    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onTimeout);
    };
    signal?.addEventListener("abort", onTimeout, { once: true });
    client.shell({ ...TERMINAL }, (err, stream) => {
      cleanup();
      if (err) return reject(protocolError("O equipamento recusou o terminal SSH."));
      attach(stream);
      resolve();
    });
  });
}

// "\r<espaços>\r" é como a MDCLI apaga a linha "---- More ----" ao avançar a página.
function normalizeTerminal(text) {
  return text
    .replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "")
    .replace(/\r +\r/g, "")
    .replace(/\r/g, "");
}

export async function openMdcliSession(options) {
  const { timeoutMs, signal, writable = false } = options;
  const client = await connectSsh(options);
  let stream;
  const decoder = new StringDecoder("utf8");
  let buffer = "";
  let bytes = 0;
  let maxBytes = MAX_OUTPUT_BYTES;
  let pending = null;
  let closed = false;

  // Depois de uma falha não dá para saber a que comando pertence a próxima saída.
  const settle = (error, value) => {
    const current = pending;
    pending = null;
    current?.cleanup();
    if (error) {
      closed = true;
      destroyQuietly(client);
      current?.reject(error);
    } else {
      current?.resolve(value);
    }
  };

  const inspect = () => {
    if (!pending) return;
    if (PAGER.test(buffer)) {
      buffer = buffer.replace(PAGER, "");
      stream.write(" ");
      return;
    }
    const asked = pending.question && QUESTION.test(buffer);
    if (!asked && !buffer.endsWith(PROMPT_END)) return;
    const text = normalizeTerminal(buffer);
    if (asked) return settle(null, { question: true, text });
    const replies = [];
    let start = 0;
    for (const match of text.matchAll(PROMPTS)) {
      replies.push({ body: text.slice(start, match.index), context: match[1], path: match[2] });
      start = match.index + match[0].length;
    }
    if (replies.length < pending.prompts) return;
    settle(null, { replies });
  };

  const attach = (channel) => {
    stream = channel;
    stream.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > maxBytes) {
        return settle(protocolError("Resposta do equipamento excedeu o limite permitido."));
      }
      buffer += decoder.write(chunk);
      inspect();
    });
    stream.stderr?.on("data", () => {});
    stream.on("close", () => settle(protocolError(TERMINAL_CLOSED)));
  };

  try {
    await openShell(client, timeoutMs, signal, attach);
  } catch (error) {
    destroyQuietly(client);
    throw error;
  }

  const exchange = (lines, { signal: callSignal, limitMs = timeoutMs, question = false } = {}) =>
    new Promise((resolve, reject) => {
      if (pending) return reject(new Error("Já existe um comando em andamento neste terminal."));
      const signals = [signal, callSignal].filter(Boolean);
      const onTimeout = () => settle(timeoutError("Tempo limite esgotado na leitura SSH."));
      const timer = setTimeout(onTimeout, limitMs);
      timer.unref?.();
      pending = {
        prompts: Math.max(1, lines.length),
        question,
        resolve,
        reject,
        cleanup() {
          clearTimeout(timer);
          for (const item of signals) item.removeEventListener("abort", onTimeout);
        },
      };
      if (closed) return settle(protocolError(TERMINAL_CLOSED));
      if (signals.some((item) => item.aborted)) return onTimeout();
      for (const item of signals) item.addEventListener("abort", onTimeout, { once: true });
      if (lines.length > 0) {
        buffer = "";
        bytes = 0;
        stream.write(lines.map((line) => `${line}\n`).join(""));
      }
      inspect();
    });

  const abandon = (error) => {
    closed = true;
    destroyQuietly(client);
    return error;
  };

  // O prompt inicial pode ter chegado junto com a abertura do terminal.
  let greeting;
  try {
    [greeting] = (await exchange([])).replies;
  } catch (error) {
    // Login aceito e terminal fechado antes do prompt: as 8 vagas estão ocupadas.
    if (error?.message === TERMINAL_CLOSED) error.code = "DEVICE_BUSY";
    throw error;
  }
  const at = greeting.context.lastIndexOf("@");
  if (at <= 0 || greeting.context.startsWith("(") || greeting.path) {
    throw abandon(protocolError("Prompt inesperado no terminal do equipamento."));
  }
  const homeContext = greeting.context;
  const isHome = (reply) => reply.context === homeContext && !reply.path;

  // Retira o eco e devolve só a resposta. Eco diferente do que foi enviado significa que
  // não dá mais para saber a que comando a saída pertence.
  function takeBody(reply, command) {
    if (!reply.body.startsWith(command)) {
      throw abandon(protocolError("Resposta fora de sincronia no terminal do equipamento."));
    }
    return reply.body.slice(command.length).trim();
  }

  function rejection(body) {
    if (/(?:^|\n)\s*Error:/.test(body)) return body.match(/Error:[^\n]*/)[0];
    if (!body.includes("ietf-netconf:rpc-error")) return null;
    return body.match(/"error-message":\s*"([^"]*)"/)?.[1] ?? "rpc-error";
  }

  // Devolve o objeto JSON da consulta, ou `null` quando o nó existe e está vazio.
  async function read(command, options = {}) {
    if (!READ_COMMAND.test(command)) {
      throw new Error("Comando fora da lista de consultas permitidas.");
    }
    if (closed) throw protocolError("Conexão com o roteador já encerrada.");
    maxBytes = MAX_OUTPUT_BYTES;
    const [reply] = (await exchange([command], options)).replies;
    const body = takeBody(reply, command);
    if (!isHome(reply)) {
      throw abandon(protocolError("Resposta fora de sincronia no terminal do equipamento."));
    }
    if (!body) return null;
    if (rejection(body)) throw protocolError("O equipamento recusou a consulta.");
    try {
      return JSON.parse(body);
    } catch {
      throw protocolError("O equipamento respondeu fora do formato esperado.");
    }
  }

  // Envia as linhas de uma vez e confere cada resposta. Uma linha recusada não desfaz as
  // outras: quem chama decide entre descartar a edição e seguir.
  async function run(lines, options = {}) {
    if (!writable) throw new Error("Este terminal é somente leitura.");
    for (const line of lines) {
      if (!ACTION_COMMANDS.some((pattern) => pattern.test(line))) {
        throw new Error("Comando fora da lista de ações permitidas.");
      }
    }
    if (closed) throw protocolError("Conexão com o roteador já encerrada.");
    maxBytes = options.maxBytes ?? MAX_OUTPUT_BYTES;
    const { replies } = await exchange(lines, options);
    const bodies = replies.map((reply, index) => takeBody(reply, lines[index] ?? ""));
    const refused = bodies.findIndex((body) => rejection(body));
    if (refused >= 0) throw new MdcliRejectedError(lines[refused], rejection(bodies[refused]));
    return { bodies, home: isHome(replies.at(-1)) };
  }

  // Grava a configuração ativa na de inicialização. É o único comando que faz pergunta.
  async function save(options = {}) {
    if (!writable) throw new Error("Este terminal é somente leitura.");
    if (closed) throw protocolError("Conexão com o roteador já encerrada.");
    maxBytes = MAX_OUTPUT_BYTES;
    let answer = await exchange(["save"], { ...options, question: true });
    if (answer.question) answer = await exchange(["y"], options);
    if (!/successfully/i.test(answer.replies[0].body)) {
      throw new MdcliRejectedError("save", rejection(answer.replies[0].body));
    }
  }

  return {
    systemName: homeContext.slice(at + 1),
    read,
    run,
    save,
    get closed() {
      return closed;
    },
    close() {
      if (closed) return;
      closed = true;
      try {
        client.end();
      } catch {}
    },
  };
}
