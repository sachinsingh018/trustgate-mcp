// Admin auth state shared by the header popover and every admin-only action.
// The token lives in sessionStorage only (see api.ts); nothing here persists it elsewhere.
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { initialAdminToken, storeAdminToken } from "./api";

interface AuthValue {
  token: string;
  hasToken: boolean;
  setToken: (next: string) => void;
  authOpen: boolean;
  setAuthOpen: (open: boolean) => void;
  /** Opens the header Admin Auth popover, scrolling it into view first. */
  requestUnlock: () => void;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setTokenState] = useState<string>(() => initialAdminToken());
  const [authOpen, setAuthOpen] = useState(false);

  const setToken = useCallback((next: string) => {
    setTokenState(next);
    storeAdminToken(next);
  }, []);

  const requestUnlock = useCallback(() => {
    window.scrollTo({ top: 0, behavior: "smooth" });
    setAuthOpen(true);
  }, []);

  const value = useMemo<AuthValue>(
    () => ({ token, hasToken: token.trim().length > 0, setToken, authOpen, setAuthOpen, requestUnlock }),
    [token, setToken, authOpen, requestUnlock],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const ctx = useContext(AuthContext);
  if (ctx === null) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}

/** Dev builds may carry VITE_DEMO_ADMIN_TOKEN for a 1-click unlock; production bundles never do. */
export function devAdminToken(): string | null {
  if (!import.meta.env.DEV) return null;
  const value = import.meta.env.VITE_DEMO_ADMIN_TOKEN;
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

export function isLocalhost(): boolean {
  const host = window.location.hostname;
  return host === "localhost" || host === "127.0.0.1" || host === "[::1]";
}
