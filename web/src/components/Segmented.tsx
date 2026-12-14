/** One choice out of a few, as a row of joined buttons. */
export function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  /** What is being chosen, for screen readers. */
  label: string;
  value: T;
  options: { value: T; label: string; count?: number | string; disabled?: string }[];
  onChange: (value: T) => void;
}) {
  return (
    <fieldset
      className="flex w-fit max-w-full flex-wrap gap-0.5 rounded-lg border border-input p-0.5"
      aria-label={label}
    >
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={o.value === value}
          disabled={o.disabled !== undefined}
          title={o.disabled}
          onClick={() => onChange(o.value)}
          className="rounded-md px-2.5 py-1 text-[13px] font-medium text-muted-foreground hover:text-foreground disabled:pointer-events-none disabled:opacity-50 aria-pressed:bg-foreground aria-pressed:text-background"
        >
          {o.label}
          {o.count !== undefined && (
            <span className="ml-1.5 font-mono tabular-nums">{o.count}</span>
          )}
        </button>
      ))}
    </fieldset>
  );
}
