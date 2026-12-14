/** The daemon mark. Its lime and graphite are the brand's, the same in both themes. */
export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 26 26" className={className} aria-hidden="true">
      <rect x="1" y="1" width="24" height="24" rx="7" fill="#c6f432" />
      <path d="M8 17V9h4.2a4 4 0 0 1 0 8H8Z" fill="none" stroke="#0b0e13" strokeWidth="2.2" />
    </svg>
  );
}
