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
import { WindowResizeHandle } from '@/components/WindowResizeHandle';
import { type UIMessages } from '@/i18n/messages';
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

export function ErrorView({ messages }: { messages: UIMessages }) {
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
      title={active ? `${active.pluginName} 异常` : t.title}
      gridCols={12}
      labels={messages.shell}
      bodyClassName="webui-shell-body min-h-0 overflow-hidden"
      showFooter={false}
      onClose={() => void invokeSafe('error.dismiss', {})}
      headerActions={
        errors.length > 1 ? (
          <Button variant="secondary" size="sm" onClick={() => void invokeSafe('error.dismiss', {})}>
            <X className="size-3.5" />
            <span>{t.dismissAll}</span>
          </Button>
        ) : undefined
      }
    >
      <Surface
        material="acrylic"
        blur={4.0}
        noise={0}
        blurRounding={0}
        className="col-span-12 flex min-h-0 flex-col overflow-hidden rounded-none border-0 bg-[color:var(--ui-surface-gaussian)]"
      >
        {errors.length > 1 && (
          <div className="shrink-0 border-b border-[color:var(--ui-border-subtle)] px-4 py-1 sm:py-2">
            {errors.length <= 4 ? (
              <SegmentedControl
                size="sm"
                value={active?.pluginKey ?? ''}
                options={errors.map((err) => ({
                  value: err.pluginKey,
                  label: err.pluginName,
                  badge: err.count,
                }))}
                onValueChange={setSelectedKey}
                className="max-w-full overflow-x-auto"
              />
            ) : (
              <Select
                size="sm"
                value={active?.pluginKey ?? ''}
                options={errors.map((err) => ({
                  value: err.pluginKey,
                  label: `${err.pluginName} (${err.count}${t.countUnit})`,
                }))}
                onValueChange={setSelectedKey}
                className="w-full"
              />
            )}
          </div>
        )}

        {!snapshot ? (
          <div className="flex min-h-0 flex-1 flex-col gap-3 p-4">
            <Skeleton className="h-4 w-48" />
            <Skeleton className="h-3.5 w-72 max-w-full" />
            <Skeleton className="min-h-0 flex-1 rounded-lg" />
          </div>
        ) : !active ? (
          <div className="flex flex-1 items-center justify-center p-6 text-sm text-[color:var(--ui-text-muted)]">
            {t.empty}
          </div>
        ) : (
          <>
            <div className="shrink-0 border-b border-rose-500/30 bg-rose-500/8 px-4 py-1.5 sm:py-3">
              <div className="flex flex-wrap items-start justify-between gap-2.5">
                <div className="flex min-w-0 flex-1 items-center gap-2.5">
                  <AlertOctagon className="size-5 shrink-0 text-rose-600 dark:text-rose-400" />
                  <div className="min-w-0 space-y-0.5">
                    <div className="truncate text-sm font-bold text-rose-600 dark:text-rose-400" title={active.message}>
                      {active.message || t.subtitle}
                    </div>
                    <div className="truncate font-mono text-xs text-[color:var(--ui-text)]">
                      {active.exceptionType}: {active.exceptionMessage}
                    </div>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Badge variant="destructive" className="font-mono text-xs tabular-nums">
                    {active.count}
                    {t.countUnit}
                  </Badge>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void invokeSafe('error.copy', { pluginKey: active.pluginKey })}
                  >
                    <Copy className="size-3.5" />
                    <span>{t.copy}</span>
                  </Button>
                </div>
              </div>
            </div>

            <div className="flex min-h-0 flex-1 flex-col overflow-hidden px-4 py-1 sm:py-2">
              <div
                className={
                  'mb-2 flex shrink-0 items-center justify-between text-xs ' +
                  'font-medium text-[color:var(--ui-text-muted)]'
                }
              >
                <span>{t.stackTrace}</span>
                <button
                  type="button"
                  data-dalamud-interactive=""
                  onClick={() => void invokeSafe('error.dismiss', { pluginKey: active.pluginKey })}
                  className={cn(
                    'cursor-pointer rounded text-xs text-[color:var(--ui-text-muted)] transition-colors',
                    'hover:text-[color:var(--ui-text)]',
                  )}
                >
                  {t.dismiss}
                </button>
              </div>
              <ScrollArea
                className={
                  'min-h-0 flex-1 rounded-lg border border-[color:var(--ui-border)] ' +
                  'bg-[color:var(--ui-surface-control)] px-3 py-1 sm:py-2'
                }
              >
                <pre
                  data-dalamud-interactive=""
                  className={
                    'select-text font-mono text-xs leading-relaxed ' +
                    'whitespace-pre-wrap break-all text-[color:var(--ui-text)]'
                  }
                >
                  {active.stackTrace}
                </pre>
              </ScrollArea>
            </div>

            <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-[color:var(--ui-border-subtle)] px-3 py-1.5 pr-6">
              <div className="flex min-w-0 items-center gap-2">
                <Button
                  variant="pillBlue"
                  size="sm"
                  aria-label={t.retry}
                  title={t.retry}
                  onClick={() => void invokeSafe('error.retry', { pluginKey: active.pluginKey })}
                >
                  <RotateCcw className="hidden size-3.5 md:block" />
                  <span>{t.retry}</span>
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  aria-label={t.reload}
                  title={t.reload}
                  onClick={() => void invokeSafe('error.reload', { pluginKey: active.pluginKey })}
                >
                  <RefreshCw className="hidden size-3.5 md:block" />
                  <span>{t.reload}</span>
                </Button>
                {active.canUnload && (
                  <Button
                    variant="destructive"
                    size="sm"
                    aria-label={t.disable}
                    title={t.disable}
                    onClick={() => void invokeSafe('error.unload', { pluginKey: active.pluginKey })}
                  >
                    <PowerOff className="hidden size-3.5 md:block" />
                    <span>{t.disable}</span>
                  </Button>
                )}
              </div>
              <Button
                variant="ghost"
                size="sm"
                aria-label={t.openLog}
                title={t.openLog}
                onClick={() => void invokeSafe('error.openLog')}
              >
                <Terminal className="size-3.5" />
                <span className="hidden md:inline">{t.openLog}</span>
              </Button>
            </div>
          </>
        )}
      </Surface>
      <WindowResizeHandle hint={messages.shell.resizeHint} />
    </WindowShell>
  );
}
