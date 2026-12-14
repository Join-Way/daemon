import { useEffect, useState } from "react";

export const THEMES = ["system", "dark", "light"] as const;
export type Theme = (typeof THEMES)[number];

// The script in index.html reads the same key before first paint: keep them in step.
const KEY = "daemon.theme";
const prefersDark = () => window.matchMedia("(prefers-color-scheme: dark)");

function stored(): Theme {
  try {
    const value = localStorage.getItem(KEY);
    if ((THEMES as readonly string[]).includes(value ?? "")) return value as Theme;
  } catch {
    // storage can be blocked; fall back to the default
  }
  return "dark";
}

function apply(theme: Theme) {
  const dark = theme === "dark" || (theme === "system" && prefersDark().matches);
  document.documentElement.classList.toggle("dark", dark);
}

/** The chosen theme, applied to <html> and remembered. Dark unless chosen otherwise. */
export function useTheme(): [Theme, (theme: Theme) => void] {
  const [theme, setTheme] = useState<Theme>(stored);

  useEffect(() => {
    apply(theme);
    if (theme !== "system") return;
    const media = prefersDark();
    const onChange = () => apply("system");
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, [theme]);

  const choose = (next: Theme) => {
    try {
      localStorage.setItem(KEY, next);
    } catch {
      // the choice then lasts until reload
    }
    setTheme(next);
  };
  return [theme, choose];
}
