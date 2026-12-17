import { Button, Input, Surface, cn } from '@dalamud-dr/ui';
import { Send } from 'lucide-react';
import { type KeyboardEvent } from 'react';
import { type UiMessages } from '@/i18n/messages';

interface ConsoleCommandBarProps {
  t: UiMessages['console'];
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
    <Surface
      material="acrylic"
      blur={3.2}
      noise={0.1}
      className="col-span-12 flex shrink-0 items-center gap-2 px-2.5 py-1.5"
    >
      <Input
        value={commandText}
        onChange={(e) => onCommandChange(e.target.value)}
        onKeyDown={onKeyDown}
        placeholder={t.commandPlaceholder}
        className={cn(
          'h-7 font-mono text-[11.5px]',
          cmdStatus === true && 'border-emerald-500/70',
          cmdStatus === false && 'border-rose-500/80',
        )}
      />
      <Button variant="pillBlue" size="xs" onClick={onSubmit}>
        <Send className="size-3" />
        <span>{t.send}</span>
      </Button>
    </Surface>
  );
}
