import {
  Badge,
  Button,
  ScrollArea,
  SegmentedControl,
  Select,
  Skeleton,
  Surface,
  WindowShell,
  cn,
} from '@dalamud-dr/ui';
import { useDalamudChannel } from '@dalamud-dr/webview/react';
import { AlertOctagon, Copy, PowerOff, RefreshCw, RotateCcw, Terminal, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { type UiMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';

interface ErrorEntryDto {
  readonly pluginKey: string;
  readonly pluginName: string;
  readonly message: string;
  readonly exceptionType: string;
  readonly exceptionMessage: string;
  readonly stackTrace: string;
  readonly count: number;
  readonly updatedAt: number;
  readonly canUnload: boolean;
}

interface ErrorSnapshot {
  readonly errors: readonly ErrorEntryDto[];
}

export function ErrorView({ messages }: { messages: UiMessages }) {
  const snapshot = useDalamudChannel<ErrorSnapshot>('error.state');
  const errors = snapshot?.errors ?? [];
  const [selectedKey, setSelectedKey] = useState<string>('');

  useEffect(() => {
    if (errors.length === 0) {
      setSelectedKey('');
      return;
    }
    if (!errors.some((e) => e.pluginKey === selectedKey)) {
      setSelectedKey(errors[0].pluginKey);
    }
  }, [errors, selectedKey]);

  const active = errors.find((e) => e.pluginKey === selectedKey) ?? errors[0];
  const t = messages.error;

  return (
    <WindowShell
      title={active ? `${active.pluginName} Error` : t.title}
      gridCols={12}
      labels={messages.shell}
      bodyClassName="min-h-0 overflow-hidden"
      onClose={() => void invokeSafe('error.dismiss', {})}
      headerActions={
        errors.length > 1 ? (
          <Button variant="secondary" size="xs" onClick={() => void invokeSafe('error.dismiss', {})}>
            <X className="size-3" />
            <span>{t.dismissAll}</span>
          </Button>
        ) : undefined
      }
      footerLeft={
        active ? (
          <div className="flex min-w-0 items-center gap-1.5" data-dalamud-no-drag="">
            <Button
              variant="pillBlue"
              size="xs"
              onClick={() => void invokeSafe('error.retry', { pluginKey: active.pluginKey })}
            >
              <RotateCcw className="size-3" />
              <span>{t.retry}</span>
            </Button>
            <Button
              variant="secondary"
              size="xs"
              onClick={() => void invokeSafe('error.reload', { pluginKey: active.pluginKey })}
            >
              <RefreshCw className="size-3" />
              <span>{t.reload}</span>
            </Button>
            {active.canUnload && (
              <Button
                variant="destructive"
                size="xs"
                onClick={() => void invokeSafe('error.unload', { pluginKey: active.pluginKey })}
              >
                <PowerOff className="size-3" />
                <span>{t.disable}</span>
              </Button>
            )}
          </div>
        ) : undefined
      }
      footerRight={
        <Button variant="ghost" size="xs" onClick={() => void invokeSafe('error.openLog')}>
          <Terminal className="size-3" />
          <span>{t.openLog}</span>
        </Button>
      }
    >
      <div className="col-span-12 flex min-h-0 flex-col gap-2.5 overflow-hidden">
        {errors.length > 1 && (
          <Surface material="acrylic" blur={3.2} noise={0.1} className="shrink-0 p-2">
            {errors.length <= 4 ? (
              <SegmentedControl
                size="xs"
                value={active?.pluginKey ?? ''}
                options={errors.map((err) => ({
                  value: err.pluginKey,
                  label: err.pluginName,
                  badge: err.count,
                }))}
                onValueChange={setSelectedKey}
                className="max-w-full flex-wrap"
              />
            ) : (
              <Select
                size="xs"
                value={active?.pluginKey ?? ''}
                options={errors.map((err) => ({
                  value: err.pluginKey,
                  label: `${err.pluginName} (${err.count}${t.countUnit})`,
                }))}
                onValueChange={setSelectedKey}
                className="w-full"
              />
            )}
          </Surface>
        )}

        {!snapshot ? (
          <>
            <Surface material="acrylic" blur={3.2} noise={0.1} className="shrink-0 space-y-2 p-3">
              <Skeleton className="h-3.5 w-48" />
              <Skeleton className="h-3 w-72 max-w-full" />
            </Surface>
            <Surface
              material="gaussian"
              blur={3.6}
              className="flex min-h-0 flex-1 flex-col gap-2 overflow-hidden p-2.5"
            >
              <Skeleton className="h-3 w-24" />
              <Skeleton className="min-h-0 flex-1 rounded-lg" />
            </Surface>
          </>
        ) : !active ? (
          <Surface
            material="gaussian"
            blur={3.6}
            className="flex flex-1 items-center justify-center p-6 text-xs text-[color:var(--ui-text-muted)]"
          >
            {t.empty}
          </Surface>
        ) : (
          <>
            <Surface
              material="acrylic"
              blur={3.2}
              noise={0.1}
              className="shrink-0 space-y-1.5 border-rose-500/40 p-3"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <AlertOctagon className="size-4 shrink-0 text-rose-600 dark:text-rose-400" />
                  <div className="min-w-0">
                    <div className="text-xs font-bold text-rose-600 dark:text-rose-400">
                      {active.message || t.subtitle}
                    </div>
                    <div className="truncate font-mono text-[11px] text-[color:var(--ui-text)]">
                      {active.exceptionType}: {active.exceptionMessage}
                    </div>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <Badge variant="destructive" className="font-mono text-[10px] tabular-nums">
                    {active.count}
                    {t.countUnit}
                  </Badge>
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={() => void invokeSafe('error.copy', { pluginKey: active.pluginKey })}
                  >
                    <Copy className="size-3" />
                    <span>{t.copy}</span>
                  </Button>
                </div>
              </div>
            </Surface>

            <Surface material="gaussian" blur={3.6} className="flex min-h-0 flex-1 flex-col overflow-hidden p-2.5">
              <div
                className={
                  'mb-1.5 flex shrink-0 items-center justify-between text-[11px] ' +
                  'font-medium text-[color:var(--ui-text-muted)]'
                }
              >
                <span>{t.stackTrace}</span>
                <button
                  type="button"
                  data-dalamud-interactive=""
                  onClick={() => void invokeSafe('error.dismiss', { pluginKey: active.pluginKey })}
                  className={cn(
                    'cursor-pointer rounded text-[10.5px] text-[color:var(--ui-text-muted)] transition-colors',
                    'hover:text-[color:var(--ui-text)]',
                    'focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[color:var(--ui-accent)]',
                  )}
                >
                  {t.dismiss}
                </button>
              </div>
              <ScrollArea
                className={
                  'min-h-0 flex-1 rounded-lg border border-[color:var(--ui-border)] ' +
                  'bg-[color:var(--ui-surface-control)] p-2.5'
                }
              >
                <pre
                  data-dalamud-interactive=""
                  className={
                    'select-text font-mono text-[11px] leading-relaxed ' +
                    'whitespace-pre-wrap break-all text-[color:var(--ui-text)]'
                  }
                >
                  {active.stackTrace}
                </pre>
              </ScrollArea>
            </Surface>
          </>
        )}
      </div>
    </WindowShell>
  );
}
