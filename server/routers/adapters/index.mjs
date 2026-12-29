import { HttpError } from "../../errors.mjs";
import { createHuaweiAr280Adapter } from "./huawei-ar280.mjs";
import { createMikrotikRouterOsAdapter } from "./mikrotik-routeros.mjs";

function createMikrotikSshUnsupportedAdapter() {
  return {
    brand: "mikrotik",
    transport: "ssh",
    supportedActions() {
      return [];
    },
    async testConnection() {
      return {
        status: "unsupported_version",
        model: null,
        firmware: null,
        identity: null,
        observedState: null,
      };
    },
    async open() {
      const err = new HttpError(
        501,
        "Transporte SSH MikroTik não suportado nesta versão.",
      );
      err.code = "UNSUPPORTED_VERSION";
      err.preSend = true;
      throw err;
    },
  };
}

export function createAdapterRegistry({
  config,
  overrides = null,
  mikrotikAdapterFactory = createMikrotikRouterOsAdapter,
} = {}) {
  const devBenchHost =
    config?.nodeEnv === "development" || config?.nodeEnv === "test"
      ? (config?.routerMikrotikBenchHost || null)
      : null;
  // A liberação de NAT vale em qualquer NODE_ENV e já inclui conntrack.
  const natBenchHost = config?.routerMikrotikNatBenchHost || null;
  const benchHost = devBenchHost || natBenchHost;
  const mikrotikOptions = { benchHost };
  if (
    config?.routerMikrotikConntrackBenchHost &&
    config.routerMikrotikConntrackBenchHost !== natBenchHost
  ) {
    mikrotikOptions.conntrackBenchHost = config.routerMikrotikConntrackBenchHost;
  }

  const builtin = new Map([
    [
      "huawei:AR280:ssh",
      createHuaweiAr280Adapter({
        connectTimeoutMs: config?.routerConnectTimeoutMs ?? 5000,
        benchHost: config?.routerHuaweiNatBenchHost || null,
      }),
    ],
    ["mikrotik:https", mikrotikAdapterFactory(mikrotikOptions)],
    ["mikrotik:ssh", createMikrotikSshUnsupportedAdapter()],
  ]);

  const injected = new Map();
  if (overrides && typeof overrides === "object") {
    for (const [key, adapter] of Object.entries(overrides)) {
      if (adapter && typeof adapter === "object") injected.set(key, adapter);
    }
  }

  function resolve({ brand, model, transport }) {
    const exactKey = `${brand}:${model}:${transport}`;
    if (injected.has(exactKey)) return injected.get(exactKey);
    const brandTransportKey = `${brand}:${transport}`;
    if (injected.has(brandTransportKey)) return injected.get(brandTransportKey);
    if (builtin.has(exactKey)) return builtin.get(exactKey);
    if (builtin.has(brandTransportKey)) return builtin.get(brandTransportKey);
    return null;
  }

  return { resolve };
}
