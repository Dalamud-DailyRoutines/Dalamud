import { Badge, ScrollArea, Separator, Skeleton, Surface, cn, syncDalamudRegions } from '@dalamud-dr/ui';
import { useDalamudChannel } from '@dalamud-dr/webview/react';
import { Activity, ChevronRight, Package, Settings, Terminal } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { useEffect, useRef, useState } from 'react';
import { DalamudLogo } from '@/components/DalamudLogo';
import { type UiMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';

interface TitleMenuEntryDto {
  readonly id: string;
  readonly name: string;
  readonly isInternal: boolean;
}

interface TitleMenuSnapshot {
  readonly dalamudVersion: string;
  readonly gameVersion: string;
  readonly loadedPluginCount: number;
  readonly entries: readonly TitleMenuEntryDto[];
}

export function TitleMenuView({ messages }: { messages: UiMessages }) {
  const state = useDalamudChannel<TitleMenuSnapshot>('titlemenu.state');
  const [expanded, setExpanded] = useState(false);
  const closeTimerRef = useRef<number | null>(null);
  const t = messages.titlemenu;

  const cancelPendingClose = () => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
  };

  const scheduleClose = () => {
    cancelPendingClose();
    closeTimerRef.current = window.setTimeout(() => {
      closeTimerRef.current = null;
      setExpanded(false);
    }, 150);
  };

  useEffect(() => {
    syncDalamudRegions();
  }, [expanded, state?.entries.length]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        cancelPendingClose();
        setExpanded(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      cancelPendingClose();
    };
  }, []);

  const entries = state?.entries ?? [];
  const versionText = state?.dalamudVersion.split('+')[0] ?? '';

  return (
    <div
      className="pointer-events-none flex h-full w-full flex-col items-start p-2 select-none"
      onMouseLeave={scheduleClose}
    >
      <div
        className="pointer-events-none flex flex-col items-start"
        onMouseEnter={() => {
          cancelPendingClose();
          setExpanded(true);
        }}
      >
        <Surface
          material="acrylic"
          blur={3.0}
          noise={0.08}
          blurRounding={14}
          data-dalamud-interactive=""
          className="pointer-events-auto flex items-center gap-2 rounded-[14px] px-3 py-2"
        >
          <button
            type="button"
            data-dalamud-interactive=""
            onClick={() => {
              cancelPendingClose();
              setExpanded((v) => !v);
            }}
            className={cn(
              'flex cursor-pointer items-center gap-2 rounded-lg text-left',
              'focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[color:var(--ui-accent)]',
            )}
          >
            <DalamudLogo size={28} />
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-xs font-bold text-[color:var(--ui-text)]">
                <span>{t.badgeTitle}</span>
                {state ? (
                  <Badge variant="outline" className="text-[9.5px]">
                    <span className="font-mono tabular-nums">{state.loadedPluginCount}</span>
                    <span className="font-sans">{t.loadedLabel}</span>
                  </Badge>
                ) : (
                  <Skeleton className="h-4 w-16 rounded-full" />
                )}
              </div>
              {versionText ? (
                <div className="truncate font-mono text-[10px] text-[color:var(--ui-text-muted)]">
                  {versionText}
                </div>
              ) : (
                !state && <Skeleton className="mt-1 h-2.5 w-24" />
              )}
            </div>
            <ChevronRight
              className={cn(
                'ml-1 size-3.5 text-[color:var(--ui-text-muted)] transition-transform',
                expanded && 'rotate-90',
              )}
            />
          </button>
        </Surface>

        <AnimatePresence onExitComplete={() => syncDalamudRegions()}>
          {expanded && (
            <motion.div
              data-dalamud-interactive=""
              initial={{ opacity: 0, y: -4, scale: 0.98 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: -4, scale: 0.98 }}
              transition={{ duration: 0.14 }}
              onUpdate={() => syncDalamudRegions()}
              onAnimationComplete={() => syncDalamudRegions()}
              className="pointer-events-auto w-full pt-2"
            >
              <Surface
                material="gaussian"
                blur={3.6}
                blurRounding={14}
                data-dalamud-interactive=""
                className="flex w-[min(18rem,calc(100vw-1rem))] flex-col gap-1.5 rounded-[14px] p-2 shadow-xl"
              >
                <div className="grid grid-cols-12 gap-1">
                  <QuickButton
                    icon={Package}
                    label={t.openHub}
                    onClick={() => void invokeSafe('titlemenu.openHub')}
                  />
                  <QuickButton
                    icon={Settings}
                    label={t.openSettings}
                    onClick={() => void invokeSafe('titlemenu.openSettings')}
                  />
                  <QuickButton
                    icon={Terminal}
                    label={t.openLog}
                    onClick={() => void invokeSafe('titlemenu.openLog')}
                  />
                  <QuickButton
                    icon={Activity}
                    label={t.openDiagnostics}
                    onClick={() => void invokeSafe('titlemenu.openDiagnostics')}
                  />
                </div>

                <Separator className="my-0.5" />

                <div className="px-1 text-[10.5px] font-medium text-[color:var(--ui-text-muted)]">
                  {t.entriesTitle}
                </div>
                {!state ? (
                  <div className="space-y-1 p-1">
                    <Skeleton className="h-7 w-full rounded-lg" />
                    <Skeleton className="h-7 w-full rounded-lg" />
                  </div>
                ) : entries.length === 0 ? (
                  <div className="px-2 py-2 text-[11px] text-[color:var(--ui-text-muted)]">{t.noEntries}</div>
                ) : (
                  <ScrollArea className="max-h-52 space-y-1 pr-0.5">
                    {entries.map((entry) => (
                      <button
                        key={entry.id}
                        type="button"
                        data-dalamud-interactive=""
                        onClick={() => void invokeSafe('titlemenu.trigger', { id: entry.id })}
                        className={cn(
                          'flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg',
                          'border border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)]',
                          'px-2.5 py-1.5 text-left text-xs text-[color:var(--ui-text)] transition-colors',
                          'hover:bg-[color:var(--ui-surface-card-hover)] focus-visible:outline-none',
                          'focus-visible:ring-1 focus-visible:ring-[color:var(--ui-accent)]',
                        )}
                      >
                        <span className="truncate">{entry.name}</span>
                        <ChevronRight className="size-3 shrink-0 text-[color:var(--ui-text-muted)]" />
                      </button>
                    ))}
                  </ScrollArea>
                )}
              </Surface>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </div>
  );
}

function QuickButton({
  icon: Icon,
  label,
  onClick,
}: {
  icon: typeof Package;
  label: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      data-dalamud-interactive=""
      onClick={onClick}
      className={cn(
        'col-span-6 flex cursor-pointer items-center gap-1.5 rounded-lg border',
        'border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)] px-2 py-1.5',
        'text-left text-[11px] font-medium text-[color:var(--ui-text)] transition-colors',
        'hover:bg-[color:var(--ui-accent-soft)] focus-visible:outline-none',
        'focus-visible:ring-1 focus-visible:ring-[color:var(--ui-accent)]',
      )}
    >
      <Icon className="size-3 shrink-0 text-[color:var(--ui-accent)]" />
      <span className="truncate">{label}</span>
    </button>
  );
}
