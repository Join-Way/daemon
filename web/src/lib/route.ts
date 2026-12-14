import { useEffect, useState } from "react";

export const TABS = ["servers", "sites", "alerts"] as const;
export type Tab = (typeof TABS)[number];

/** What location.hash points at: a dashboard tab or one server's page. */
export type Route = { view: "tab"; tab: Tab } | { view: "server"; id: string };

const SERVER_PREFIX = "server/";

export function parseRoute(hash: string): Route {
  const h = hash.replace(/^#/, "");
  if (h.startsWith(SERVER_PREFIX) && h.length > SERVER_PREFIX.length) {
    return { view: "server", id: decodeURIComponent(h.slice(SERVER_PREFIX.length)) };
  }
  return { view: "tab", tab: (TABS as readonly string[]).includes(h) ? (h as Tab) : "servers" };
}

export function serverHref(id: string): string {
  return `#${SERVER_PREFIX}${encodeURIComponent(id)}`;
}

/**
 * The current route, kept in location.hash so it survives reloads and can be
 * linked. Navigation is plain links, so the browser's Back button works.
 */
export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  useEffect(() => {
    const onHash = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  return route;
}
