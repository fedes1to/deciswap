import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { apiFetch } from "./uiAuth";
import { incognito } from "../stores/incognito";

const fetchMock = vi.fn<typeof fetch>();

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("window", { location: { pathname: "/prefix/ui/" } });
});

afterEach(() => vi.unstubAllGlobals());

describe("apiFetch", () => {
  it("keeps the caller's headers and marks UI requests", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 200 }));

    await apiFetch("/v1/models", { headers: { "X-Session-ID": "abc" } });

    const [path, init] = fetchMock.mock.calls[0]!;
    expect(path).toBe("/prefix/v1/models");
    expect(new Headers(init?.headers).get("X-Session-ID")).toBe("abc");
    expect(new Headers(init?.headers).get("X-Llama-Swap-UI")).toBe("1");
  });
});

describe("incognito", () => {
  afterEach(() => incognito.set(false));

  it("asks not to capture inference requests only while on", async () => {
    fetchMock.mockImplementation(async () => new Response(null, { status: 200 }));
    const sent = (i: number) => new Headers(fetchMock.mock.calls[i]?.[1]?.headers).get("X-Llama-Swap-No-Capture");

    await apiFetch("/v1/chat/completions", { method: "POST" });
    incognito.set(true);
    await apiFetch("/v1/chat/completions", { method: "POST" });
    await apiFetch("/sdapi/v1/txt2img", { method: "POST" });
    await apiFetch("/upstream/m/completion", { method: "POST" });
    await apiFetch("/api/metrics/activity");
    await apiFetch("/sdcpp/v1/vid_gen", { method: "POST" });

    expect(sent(0)).toBeNull();
    expect(sent(1)).toBe("true");
    expect(sent(2)).toBe("true");
    expect(sent(3)).toBe("true");
    expect(sent(4)).toBeNull();
    expect(sent(5)).toBe("true");
  });
});
