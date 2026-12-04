import { createHuaweiAr280Adapter } from "./huawei-ar280.mjs";
import { createMikrotikRouterOsAdapter } from "./mikrotik-routeros.mjs";

export function createAdapterRegistry({ config, overrides = null } = {}) {
  const builtin = new Map([
    [
      "huawei:AR280:ssh",
      createHuaweiAr280Adapter({
        connectTimeoutMs: config?.routerConnectTimeoutMs ?? 5000,
      }),
    ],
    ["mikrotik:https", createMikrotikRouterOsAdapter()],
    ["mikrotik:ssh", createMikrotikRouterOsAdapter()],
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
