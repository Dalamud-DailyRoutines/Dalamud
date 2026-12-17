import { Button, Input, cn } from '@dalamud-dr/ui';
import { Send } from 'lucide-react';
import { type KeyboardEvent } from 'react';
import { type UIMessages } from '@/i18n/messages';

interface ConsoleCommandBarProps {
  t: UIMessages['console'];
  commandText: string;
  cmdStatus: boolean | null;
  onCommandChange: (next: string) => void;
  onKeyDown: (e: KeyboardEvent<HTMLInputElement>) => void;
  onSubmit: () => void;
}

export function ConsoleCommandBar({
  t,
  commandText,
  cmdStatus,
  onCommandChange,
  onKeyDown,
  onSubmit,
}: ConsoleCommandBarProps) {
  return (
    <div
      className={
        'col-span-12 flex shrink-0 items-center gap-2 border-t border-[color:var(--ui-border-subtle)] ' +
        'px-3 py-2 pr-7'
      }
    >
      <Input
        value={commandText}
        onChange={(e) => onCommandChange(e.target.value)}
        onKeyDown={onKeyDown}
        placeholder={t.commandPlaceholder}
        className={cn(
          'h-8 font-mono text-xs',
          cmdStatus === true && 'border-emerald-500/70',
          cmdStatus === false && 'border-rose-500/80',
        )}
      />
      <Button variant="pillBlue" size="sm" onClick={onSubmit}>
        <Send className="size-3.5" />
        <span>{t.send}</span>
      </Button>
    </div>
  );
}
