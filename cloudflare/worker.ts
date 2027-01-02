import { proxyToBackend, type ProxyEnv } from "../functions/_proxy";

interface StaticAssetsBinding {
  fetch(request: Request): Promise<Response>;
}

export interface WorkerEnv extends ProxyEnv {
  ASSETS: StaticAssetsBinding;
}

function shouldProxyToBackend(pathname: string): boolean {
  return (
    pathname.startsWith("/api/") ||
    pathname === "/api" ||
    pathname.startsWith("/webhook/") ||
    pathname.startsWith("/legal/") ||
    pathname.startsWith("/.well-known/") ||
    pathname === "/robots.txt" ||
    pathname === "/sitemap.xml"
  );
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(request.url);
    if (shouldProxyToBackend(url.pathname)) {
      return proxyToBackend({ request, env });
    }
    return env.ASSETS.fetch(request);
  },
};
