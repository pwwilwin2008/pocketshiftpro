import { proxyToBackend, type ProxyEnv } from "../_proxy";

export const onRequest = (context: { request: Request; env: ProxyEnv }): Promise<Response> =>
  proxyToBackend(context);
