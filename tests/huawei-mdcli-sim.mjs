import { EventEmitter } from "node:events";
import { readFileSync } from "node:fs";
import { createHuaweiCli, MAX_USERS, pretty } from "./huawei-device-sim.mjs";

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
 * `device` (createHuaweiDevice): equipamento com estado, para as ações do painel.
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
  device = null,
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
      device?.clients.delete(connection);
      queueMicrotask(() => stream?.emit("close"));
    };

    const connection = {
      lose() {
        device.stuckUsers += 1;
        shutdown();
      },
    };

    client.connect = (opts) => {
      log.opened++;
      queueMicrotask(() => {
        if (hangOnConnect || !alive) return;
        if (connectError) return client.emit("error", connectError);
        // A porta 22 da WAN foi parar em um computador da LAN: quem responde não é o roteador.
        if (device && (!device.managementReachable() || device.resetLogins-- > 0)) {
          return client.emit("error", Object.assign(new Error("reset"), { code: "ECONNRESET" }));
        }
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
      const cli = device ? createHuaweiCli(device) : null;
      const full = device && device.clients.size + device.stuckUsers >= MAX_USERS;
      if (device && !full) device.clients.add(connection);
      const runOnDevice = (commands) => {
        for (const command of commands) {
          if (!alive) return;
          log.commands.push(command);
          const fault = device.faults[command];
          if (fault === "hang") return;
          if (fault === "drop") return shutdown();
          const isText = typeof fault === "string" && fault !== "drop-after";
          const fixed = table[command];
          const { reply, question, dropAll, silent } = isText
            ? { reply: fault }
            : fixed !== undefined
              ? { reply: pretty(fixed) }
              : cli.run(command);
          if (fault === "drop-after") return shutdown();
          if (silent) {
            // O equipamento não percebe a perda: a vaga continua ocupada.
            device.stuckUsers += 1;
            device.clients.delete(connection);
            return;
          }
          send(
            question
              ? `${command}\r\n${question}`
              : `${command}\r\n${reply}\r\r\n${cli.prompt()}\r\r\nMDCLI> `,
          );
          if (dropAll) for (const other of [...device.clients]) other.lose();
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
        if (cli) {
          queueMicrotask(() => runOnDevice(data.replace(/\n$/, "").split("\n")));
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
          reply = pretty(reply);
        }
        const lines = `${command}\r\n${reply}\r\r\n${prompt}\r\r\nMDCLI> `.split(/(?<=\n)/);
        pages = [];
        while (lines.length > pageLines) pages.push(lines.splice(0, pageLines).join(""));
        pages.push(lines.join(""));
        queueMicrotask(nextPage);
        return true;
      };
      cb(null, stream);
      queueMicrotask(() => (busy || full ? shutdown() : send(greeting)));
    };
    client.end = shutdown;
    client.destroy = shutdown;
    return client;
  };
  return Object.assign(factory, { log });
}
