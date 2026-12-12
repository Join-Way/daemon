import { useCallback, useState } from "react";

const KEY = "daemon.adminToken";

/**
 * The admin token lives in sessionStorage: it survives reloads but not closing
 * the tab. This is an MVP stand-in until real user accounts exist.
 */
export function useAdminToken() {
  const [token, setTokenState] = useState<string | null>(() => sessionStorage.getItem(KEY));

  const setToken = useCallback((value: string | null) => {
    if (value) sessionStorage.setItem(KEY, value);
    else sessionStorage.removeItem(KEY);
    setTokenState(value);
  }, []);

  return [token, setToken] as const;
}
