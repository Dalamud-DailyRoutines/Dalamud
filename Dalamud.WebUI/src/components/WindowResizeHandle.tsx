import { Tooltip, cn } from '@dalamud-dr/ui';

interface WindowResizeHandleProps {
  readonly hint: string;
  readonly className?: string;
}

export function WindowResizeHandle({ hint, className }: WindowResizeHandleProps) {
  return (
    <Tooltip content={hint} side="left" triggerClassName={cn('absolute right-1.5 bottom-1.5 z-30', className)}>
      <div
        data-dalamud-resize="se"
        aria-label={hint}
        className={cn(
          'h-3 w-3 cursor-nwse-resize rounded-br-[4px] border-r-2 border-b-2',
          'border-[color:var(--ui-text-muted)]/45 opacity-60 transition-all duration-150',
          'hover:scale-110 hover:border-[color:var(--ui-accent)] hover:opacity-100',
        )}
      />
    </Tooltip>
  );
}
