import { Monitor, Moon, Sun } from "lucide-react";
import { THEMES, type Theme, useTheme } from "@/lib/theme";

const OPTIONS: Record<Theme, { label: string; Icon: typeof Sun }> = {
  system: { label: "System theme", Icon: Monitor },
  dark: { label: "Dark theme", Icon: Moon },
  light: { label: "Light theme", Icon: Sun },
};

export function ThemeToggle() {
  const [theme, setTheme] = useTheme();
  return (
    <fieldset className="flex gap-0.5 rounded-lg border border-input p-0.5" aria-label="Theme">
      {THEMES.map((t) => {
        const { label, Icon } = OPTIONS[t];
        return (
          <button
            key={t}
            type="button"
            aria-label={label}
            title={label}
            aria-pressed={theme === t}
            onClick={() => setTheme(t)}
            className="rounded-md p-1.5 text-muted-foreground hover:text-foreground aria-pressed:bg-muted aria-pressed:text-foreground"
          >
            <Icon aria-hidden className="size-3.5" />
          </button>
        );
      })}
    </fieldset>
  );
}
