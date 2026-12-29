import { EventEmitter } from "node:events";
import { readFileSync } from "node:fs";

// Respostas capturadas do AR280 da bancada (V600R026C00SPC100B529), sem serial e MAC.
const CAPTURE = readFileSync(new URL("./fixtures/huawei-ar280-mdcli.json", import.meta.url), "utf8");
export const HUAWEI_IDENTITY_CMD = "display devm/physical-entitys";
export const HUAWEI_INTERFACES_CMD = "display ifm/interfaces/";
export const huaweiStateCmd = (name) => `display ifm/interfaces/interface[name="${name}"]/dynamic`;
export const huaweiCapture = () => JSON.parse(CAPTURE);

export function huaweiIdentity(overrides = {}) {
  const json = huaweiCapture()[HUAWEI_IDENTITY_CMD];
  Object.assign(json["physical-entity"][0], overrides);
  return json;
}

const PROMPT = "[admin@HUAWEI]";
const MORE = "  ---- More ----";
const ERASE_MORE = `\r${" ".repeat(17)}\r`;

/**
 * Fábrica de cliente SSH falso com o comportamento de terminal medido no AR280: eco,
 * "\r\n", prompt em duas linhas, paginação e `exec` sem resposta.
 * `responses[comando]`: objeto/`null` (nó vazio), texto cru, ou função (n-ésima leitura).
 */
export function createHuaweiSshFactory({
  hostKey = Buffer.from("fixture-host-key-1"),
  acceptAuth = true,
  connectError = null,
  hangOnConnect = false,
  greeting = `\r\r\n${PROMPT}\r\r\nMDCLI> `,
  busy = false,
  responses = {},
  hangOn = null,
  dropOn = null,
  pageLines = Infinity,
  chunkSize = 700,
  prompt = PROMPT,
} = {}) {
  const log = { commands: [], execs: 0, opened: 0, closed: 0 };
  const table = { ...huaweiCapture(), ...responses };
  const reads = new Map();

  const factory = () => {
    const client = new EventEmitter();
    let alive = true;
    let stream = null;
    const shutdown = () => {
      if (!alive) return;
      alive = false;
      log.closed++;
      queueMicrotask(() => stream?.emit("close"));
    };

    client.connect = (opts) => {
      log.opened++;
      queueMicrotask(() => {
        if (hangOnConnect || !alive) return;
        if (connectError) return client.emit("error", connectError);
        if (opts.hostVerifier(hostKey) === false) {
          return client.emit("error", new Error("Host key verification failed"));
        }
        if (!acceptAuth) {
          const err = new Error("All configured authentication methods failed");
          err.level = "client-authentication";
          return client.emit("error", err);
        }
        client.emit("ready");
      });
    };

    client.exec = (_cmd, cb) => {
      log.execs++;
      const channel = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
      cb(null, channel);
      queueMicrotask(() => channel.emit("close", 255));
    };

    client.shell = (_window, cb) => {
      stream = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
      const send = (text) => {
        const bytes = Buffer.from(text, "utf8");
        for (let i = 0; i < bytes.length && alive; i += chunkSize) {
          stream.emit("data", bytes.subarray(i, i + chunkSize));
        }
      };
      let pages = [];
      const nextPage = () => {
        const page = pages.shift();
        send(pages.length ? page + MORE : page);
      };
      stream.write = (data) => {
        if (!alive) return false;
        if (data === " " && pages.length) {
          queueMicrotask(() => {
            pages[0] = ERASE_MORE + pages[0];
            nextPage();
          });
          return true;
        }
        const command = data.replace(/\n$/, "");
        log.commands.push(command);
        if (hangOn?.test(command)) return true;
        if (dropOn?.test(command)) {
          shutdown();
          return true;
        }
        const count = (reads.get(command) ?? 0) + 1;
        reads.set(command, count);
        let reply = table[command];
        if (typeof reply === "function") reply = reply(count);
        if (reply === undefined) {
          reply = "               ^\r\nError: Unrecognized command found at '^' position.\r\n";
        } else if (reply === null) {
          reply = "";
        } else if (typeof reply !== "string") {
          reply = JSON.stringify(reply, null, 2).replace(/\n/g, "\r\n");
        }
        const lines = `${command}\r\n${reply}\r\r\n${prompt}\r\r\nMDCLI> `.split(/(?<=\n)/);
        pages = [];
        while (lines.length > pageLines) pages.push(lines.splice(0, pageLines).join(""));
        pages.push(lines.join(""));
        queueMicrotask(nextPage);
        return true;
      };
      cb(null, stream);
      queueMicrotask(() => (busy ? shutdown() : send(greeting)));
    };
    client.end = shutdown;
    client.destroy = shutdown;
    return client;
  };
  return Object.assign(factory, { log });
}
