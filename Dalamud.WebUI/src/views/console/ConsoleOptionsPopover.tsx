import { Button, Popover, Slider, Switch, TogglePill } from '@dalamud-dr/ui';
import { Check, Settings2 } from 'lucide-react';
import { useState } from 'react';
import { type UiMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';

interface ConsoleOptionsPopoverProps {
  t: UiMessages['console'];
  autoScroll: boolean;
  autoOpen: boolean;
  pendingLimit: number;
  onLimitChange: (limit: number) => void;
}

export function ConsoleOptionsPopover({
  t,
  autoScroll,
  autoOpen,
  pendingLimit,
  onLimitChange,
}: ConsoleOptionsPopoverProps) {
  const [open, setOpen] = useState(false);

  return (
    <Popover
      open={open}
      onOpenChange={setOpen}
      align="end"
      minWidth={280}
      maxHeight={280}
      trigger={
        <TogglePill active={open} aria-label={t.optionsTitle} onClick={() => setOpen((v) => !v)}>
          <Settings2 className="size-3" />
        </TogglePill>
      }
    >
      <div className="w-72 max-w-full space-y-2.5 p-2 text-xs" data-dalamud-interactive="">
        <div className="text-xs font-semibold text-[color:var(--ui-text)]">{t.optionsTitle}</div>
        <div
          className={
            'divide-y divide-[color:var(--ui-border-subtle)] rounded-lg border ' +
            'border-[color:var(--ui-border-subtle)] bg-[color:var(--ui-surface-card)]'
          }
        >
          <div className="flex items-center justify-between gap-3 px-2.5 py-1.5">
            <span className="text-[color:var(--ui-text)]">{t.autoScroll}</span>
            <Switch
              checked={autoScroll}
              aria-label={t.autoScroll}
              onCheckedChange={(checked) =>
                void invokeSafe('console.setOptions', { autoScroll: checked })
              }
            />
          </div>
          <div className="flex items-center justify-between gap-3 px-2.5 py-1.5">
            <span className="text-[color:var(--ui-text)]">{t.autoOpen}</span>
            <Switch
              checked={autoOpen}
              aria-label={t.autoOpen}
              onCheckedChange={(checked) =>
                void invokeSafe('console.setOptions', { autoOpen: checked })
              }
            />
          </div>
        </div>
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="text-[color:var(--ui-text-muted)]">{t.limitLabel}</span>
            <span className="font-mono text-[color:var(--ui-text)] tabular-nums">
              {pendingLimit.toLocaleString()}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <Slider
              min={1000}
              max={250000}
              step={1000}
              value={Math.min(250000, pendingLimit)}
              aria-label={t.limitLabel}
              onValueChange={onLimitChange}
            />
            <Button
              variant="secondary"
              size="xs"
              onClick={() => void invokeSafe('console.setOptions', { logLinesLimit: pendingLimit })}
            >
              <Check className="size-3" />
              <span>{t.apply}</span>
            </Button>
          </div>
        </div>
      </div>
    </Popover>
  );
}
