import { Badge, ScrollArea, Skeleton, Surface, cn } from '@dalamud-dr/ui';
import { useState } from 'react';
import { type UIMessages } from '@/i18n/messages';
import {
  type ProfilerEntryDto,
  type ProfilerEventDto,
} from './DiagnosticsTypes';

interface ProfilerTabProps {
  hasSnapshot: boolean;
  t: UIMessages['diagnostics'];
  minTime: number;
  maxTime: number;
  laneCount: number;
  entries: readonly ProfilerEntryDto[];
  events: readonly ProfilerEventDto[];
}

export function ProfilerTab({
  hasSnapshot,
  t,
  minTime,
  maxTime,
  laneCount,
  entries,
  events,
}: ProfilerTabProps) {
  const [hoveredSpan, setHoveredSpan] = useState<ProfilerEntryDto | null>(null);
  const span = Math.max(1, maxTime - minTime);

  return (
    <Surface
      material="gaussian"
      blur={3.6}
      className="flex min-h-0 flex-1 flex-col gap-2.5 overflow-hidden p-3"
    >
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs text-[color:var(--ui-text)]">
          <Badge variant="outline" className="font-mono tabular-nums">
            {t.profiler.entriesCount}: {entries.length}
          </Badge>
          {hasSnapshot && maxTime > minTime && (
            <span className="font-mono text-[11px] tabular-nums text-[color:var(--ui-text-muted)]">
              {t.profiler.spanRange}: {((maxTime - minTime) / 1000).toFixed(2)}s
            </span>
          )}
        </div>
        {hoveredSpan && (
          <div className="truncate font-mono text-[11px] tabular-nums text-[color:var(--ui-accent)]">
            {hoveredSpan.name} ({hoveredSpan.durationMs.toFixed(1)} ms) · {hoveredSpan.memberName}
          </div>
        )}
      </div>

      {!hasSnapshot ? (
        <div
          className={
            'min-h-0 flex-1 space-y-2 rounded-xl border border-[color:var(--ui-border)] ' +
            'bg-[color:var(--ui-surface-control)] p-3'
          }
        >
          <Skeleton className="h-5 w-3/4 rounded" />
          <Skeleton className="ml-8 h-5 w-1/2 rounded" />
          <Skeleton className="ml-16 h-5 w-1/3 rounded" />
          <Skeleton className="h-5 w-2/3 rounded" />
        </div>
      ) : entries.length === 0 ? (
        <div className="flex flex-1 items-center justify-center text-xs text-[color:var(--ui-text-muted)]">
          {t.profiler.empty}
        </div>
      ) : (
        <ScrollArea
          data-dalamud-interactive=""
          className={
            'relative min-h-0 flex-1 rounded-xl border border-[color:var(--ui-border)] ' +
            'bg-[color:var(--ui-surface-control)] p-2'
          }
        >
          <div className="relative w-full" style={{ height: Math.max(220, laneCount * 24 + 28) }}>
            {events.map((ev, idx) => {
              const pct = ((ev.startTime - minTime) / span) * 100;
              if (pct < 0 || pct > 100) return null;
              return (
                <div
                  key={`${ev.name}-${idx}`}
                  className="pointer-events-none absolute top-0 bottom-4 w-px bg-amber-500/70"
                  style={{ left: `${pct}%` }}
                >
                  <span
                    className={
                      'absolute bottom-0 left-1 whitespace-nowrap font-mono text-[9.5px] ' +
                      'text-amber-700 dark:text-amber-300'
                    }
                  >
                    {ev.name}
                  </span>
                </div>
              );
            })}

            {entries.map((entry) => {
              const leftPct = Math.max(0, ((entry.startTime - minTime) / span) * 100);
              const rawWidthPct = ((entry.endTime - entry.startTime) / span) * 100;
              const widthPct = Math.max(0.8, rawWidthPct);
              const isHovered = hoveredSpan?.id === entry.id;
              return (
                <button
                  key={entry.id}
                  type="button"
                  data-dalamud-interactive=""
                  onMouseEnter={() => setHoveredSpan(entry)}
                  onMouseLeave={() => setHoveredSpan((cur) => (cur?.id === entry.id ? null : cur))}
                  style={{
                    left: `${leftPct}%`,
                    width: `${Math.min(widthPct, 100 - leftPct)}%`,
                    top: entry.depth * 24,
                  }}
                  className={cn(
                    'absolute flex h-5 cursor-pointer items-center overflow-hidden rounded px-1',
                    'text-left font-mono text-[10px] text-white transition-colors',
                    entry.isMainThread
                      ? 'bg-sky-600/80 hover:bg-sky-500 dark:bg-sky-500/75 dark:hover:bg-sky-400'
                      : 'bg-amber-600/80 hover:bg-amber-500 dark:bg-amber-500/75 dark:hover:bg-amber-400',
                    isHovered && 'ring-1 ring-white',
                  )}
                >
                  <span className="truncate">{entry.name}</span>
                </button>
              );
            })}
          </div>
        </ScrollArea>
      )}

      {hoveredSpan && (
        <div
          className={
            'shrink-0 rounded-lg border border-[color:var(--ui-border)] ' +
            'bg-[color:var(--ui-surface-control)] px-2.5 py-1.5 font-mono text-[10.5px] text-[color:var(--ui-text)]'
          }
        >
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={hoveredSpan.isMainThread ? 'default' : 'secondary'}>
              {hoveredSpan.isMainThread ? t.profiler.mainThread : t.profiler.workerThread}
            </Badge>
            <span className="font-semibold text-[color:var(--ui-text)]">{hoveredSpan.name}</span>
            <span className="tabular-nums text-[color:var(--ui-accent)]">
              {t.profiler.duration}: {hoveredSpan.durationMs.toFixed(2)} ms
            </span>
            {hoveredSpan.parentName && (
              <span className="text-[color:var(--ui-text-muted)]">
                {t.profiler.parent}: {hoveredSpan.parentName}
              </span>
            )}
          </div>
          <div className="truncate text-[color:var(--ui-text-muted)]">
            {hoveredSpan.memberName} ({hoveredSpan.fileName}:{hoveredSpan.lineNumber})
          </div>
        </div>
      )}
    </Surface>
  );
}
