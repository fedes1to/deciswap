import { get } from "svelte/store";
import { apiUrl } from "./apiPath";
import { incognito } from "../stores/incognito";

/** Paths that reach a model, where a request may be captured. */
const inferencePrefixes = ["/v1/", "/sdapi/", "/sdcpp/", "/upstream/"];

/**
 * Fetches a same-origin path, marking it as a UI request. When incognito is
 * on, inference requests carry X-Llama-Swap-No-Capture so they are not
 * stored. Outside a browser (the docs-agent CLI, unit tests) `window` is
 * undefined, so incognito stays off.
 */
export function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  const headers = new Headers(init?.headers);
  headers.set("X-Llama-Swap-UI", "1");
  if (typeof window !== "undefined" && get(incognito) && inferencePrefixes.some((p) => path.startsWith(p))) {
    headers.set("X-Llama-Swap-No-Capture", "true");
  }
  return fetch(apiUrl(path), { ...init, headers });
}
