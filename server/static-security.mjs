export function publicAssetPath(raw, { dev = false } = {}) {
  let path = raw;
  try {
    for (let i = 0; i < 3; i++) {
      const decoded = decodeURIComponent(path);
      if (decoded === path) break;
      path = decoded;
    }
  } catch {
    return false;
  }
  path = path.replaceAll("\\", "/");
  if (path.includes("\0") || path.split("/").includes("..")) return false;
  if (
    dev &&
    /^\/node_modules\/(?:\.vite\/deps\/[a-zA-Z0-9_./-]+\.js|vite\/dist\/client\/env\.mjs)$/.test(
      path,
    )
  )
    return true;
  if (
    /(?:^|\/)(?:\.[^/]+|data|backups?|server|scripts|deploy|docs|tests|node_modules)(?:\/|$)|\.(?:sqlite(?:-(?:wal|shm))?|db|bak|env|pem|key|md)(?:$|\/)|\/@fs\//i.test(
      path,
    )
  )
    return false;
  if (!dev) return true;
  return (
    path === "/" ||
    path === "/index.html" ||
    path === "/@vite/client" ||
    path === "/@react-refresh" ||
    /^\/src\/[a-zA-Z0-9_./-]+\.(?:m?js|jsx|css|svg|png|avif)$/.test(path) ||
    /^\/(?:assets\/)?[a-zA-Z0-9_.-]+\.(?:js|css|svg|png|avif|ico|woff2?)$/.test(
      path,
    )
  );
}
