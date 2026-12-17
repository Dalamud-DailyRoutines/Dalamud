import { Button, Popover, Switch, TogglePill } from '@dalamud-dr/ui';
import { Check, Settings2 } from 'lucide-react';
import { useState } from 'react';
import { NumericSlider } from '@/components/NumericSlider';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';

interface ConsoleOptionsPopoverProps {
  t: UIMessages['console'];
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
      minWidth={320}
      maxHeight={320}
      trigger={
        <TogglePill size="sm" active={open} aria-label={t.optionsTitle} onClick={() => setOpen((v) => !v)}>
          <Settings2 className="size-3.5" />
        </TogglePill>
      }
    >
      <div className="w-80 max-w-full space-y-3 p-2.5 text-sm" data-dalamud-interactive="">
        <div className="text-sm font-semibold text-[color:var(--ui-text)]">{t.optionsTitle}</div>
        <div
          className={
            'divide-y divide-[color:var(--ui-border-subtle)] rounded-lg border ' +
            'border-[color:var(--ui-border-subtle)] bg-[color:var(--ui-surface-card)]'
          }
        >
          <div className="flex items-center justify-between gap-3 px-3 py-2">
            <span className="text-xs font-medium text-[color:var(--ui-text)]">{t.autoScroll}</span>
            <Switch
              checked={autoScroll}
              aria-label={t.autoScroll}
              onCheckedChange={(checked) =>
                void invokeSafe('console.setOptions', { autoScroll: checked })
              }
            />
          </div>
          <div className="flex items-center justify-between gap-3 px-3 py-2">
            <span className="text-xs font-medium text-[color:var(--ui-text)]">{t.autoOpen}</span>
            <Switch
              checked={autoOpen}
              aria-label={t.autoOpen}
              onCheckedChange={(checked) =>
                void invokeSafe('console.setOptions', { autoOpen: checked })
              }
            />
          </div>
        </div>
        <div className="space-y-2">
          <div className="text-xs font-medium text-[color:var(--ui-text-muted)]">{t.limitLabel}</div>
          <NumericSlider
            min={1000}
            max={250000}
            step={1000}
            inputStep={1000}
            unit={t.linesUnit}
            value={Math.min(250000, pendingLimit)}
            ariaLabel={t.limitLabel}
            inputWidthClass="w-28"
            onValueChange={onLimitChange}
            onValueCommit={onLimitChange}
          />
          <div className="flex justify-end">
            <Button
              variant="pillBlue"
              size="sm"
              onClick={() => void invokeSafe('console.setOptions', { logLinesLimit: pendingLimit })}
            >
              <Check className="size-3.5" />
              <span>{t.apply}</span>
            </Button>
          </div>
        </div>
      </div>
    </Popover>
  );
}
