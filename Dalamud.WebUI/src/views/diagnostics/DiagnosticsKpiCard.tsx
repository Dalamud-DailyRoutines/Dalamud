import { Surface, cn } from '@dalamud-dr/ui';
import { type ReactNode } from 'react';

interface DiagnosticsKpiCardProps {
  label: string;
  value: ReactNode;
  mono?: boolean;
}

export function DiagnosticsKpiCard({ label, value, mono = true }: DiagnosticsKpiCardProps) {
  return (
    <Surface material="gaussian" blur={2.8} className="min-w-0 px-3.5 py-2.5">
      <div className="truncate font-sans text-xs text-[color:var(--ui-text-muted)]">
        {label}
      </div>
      <div
        className={cn(
          'mt-0.5 truncate text-base font-semibold text-[color:var(--ui-text)]',
          mono ? 'font-mono tabular-nums' : 'font-sans',
        )}
      >
        {value}
      </div>
    </Surface>
  );
}
