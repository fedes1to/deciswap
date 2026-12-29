import { get, writable } from "svelte/store";
import {
  AdminApiError,
  getAdminSession,
  logoutAdmin,
  needsAdminLogin,
  requestPathname,
  type AdminSession,
} from "../lib/adminApi";

/** Admin session as last reported by the server; null until the first check completes. */
export const adminSession = writable<AdminSession | null>(null);

export async function refreshAdminSession(): Promise<void> {
  try {
    adminSession.set(await getAdminSession());
  } catch (error) {
    console.error("Failed to load admin session:", error);
  }
}

/** Ends the admin session, clearing the store so the login gate takes over. */
export async function logout(): Promise<void> {
  await logoutAdmin();
  adminSession.set({ setupRequired: false, authenticated: false, username: "", twoFactorEnabled: false });
}

/** Message for a failed admin call. A 401 re-checks the session, so an expired session falls back to the login page. */
export function adminErrorMessage(error: unknown): string {
  if (error instanceof AdminApiError && error.status === 401) void refreshAdminSession();
  return error instanceof Error ? error.message : String(error);
}

/** Re-reads the session when a non-admin API call is refused with 401, so the login gate takes over. */
export function installAdminSessionGuard(): () => void {
  const originalFetch = window.fetch;
  window.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const response = await originalFetch(input, init);
    const session = get(adminSession);
    const adminConfigured = session !== null && !session.setupRequired;
    if (needsAdminLogin(requestPathname(input), response.status, adminConfigured)) {
      void refreshAdminSession();
    }
    return response;
  }) as typeof fetch;
  return () => {
    window.fetch = originalFetch;
  };
}
