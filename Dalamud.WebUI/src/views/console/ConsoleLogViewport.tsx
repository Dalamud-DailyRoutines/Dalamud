import { Button, ScrollArea, Skeleton, SPRING_SNAPPY, Surface, cn } from '@dalamud-dr/ui';
import { ArrowDown } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { type KeyboardEvent, type MutableRefObject, type RefObject } from 'react';
import { type UIMessages } from '@/i18n/messages';
import {
  LEVEL_BADGE,
  type LogEntryDto,
  ROW_CLASS,
  ROW_HEIGHT,
} from './ConsoleTypes';

function renderHighlightedText(text: string, regex: RegExp | null) {
  if (!regex || !text) return text;
  const flags = regex.flags.includes('g') ? regex.flags : `${regex.flags}g`;
  const re = new RegExp(regex.source, flags);
  const parts: Array<string | { match: string; key: number }> = [];
  let lastIndex = 0;
  let matchIndex = 0;

  while (true) {
    const match = re.exec(text);
    if (!match) break;
    if (match[0].length === 0) {
      re.lastIndex += 1;
      continue;
    }
    if (match.index > lastIndex) {
      parts.push(text.slice(lastIndex, match.index));
    }
    parts.push({ match: match[0], key: matchIndex++ });
    lastIndex = match.index + match[0].length;
    if (parts.length > 64) break;
  }

  if (parts.length === 0) return text;
  if (lastIndex < text.length) parts.push(text.slice(lastIndex));

  return parts.map((part) =>
    typeof part === 'string' ? (
      part
    ) : (
      <mark
        key={part.key}
        className="rounded bg-amber-400/35 px-0.5 text-amber-950 dark:text-amber-100"
      >
        {part.match}
      </mark>
    ),
  );
}

interface ConsoleLogViewportProps {
  t: UIMessages['console'];
  hasSnapshot: boolean;
  totalCount: number;
  totalHeight: number;
  visStart: number;
  visEnd: number;
  rowLookup: Map<number, LogEntryDto>;
  selectionRange: [number, number] | null;
  activeHighlightRegex: RegExp | null;
  pausedScroll: boolean;
  hostAutoScroll: boolean;
  scrollerRef: RefObject<HTMLDivElement | null>;
  draggingAnchorRef: MutableRefObject<number | null>;
  onScroll: () => void;
  onKeyDown: (e: KeyboardEvent<HTMLDivElement>) => void;
  onRowClick: (idx: number, shiftKey: boolean) => void;
  onSelectRange: (range: [number, number]) => void;
  onJumpToBottom: () => void;
}

export function ConsoleLogViewport({
  t,
  hasSnapshot,
  totalCount,
  totalHeight,
  visStart,
  visEnd,
  rowLookup,
  selectionRange,
  activeHighlightRegex,
  pausedScroll,
  hostAutoScroll,
  scrollerRef,
  draggingAnchorRef,
  onScroll,
  onKeyDown,
  onRowClick,
  onSelectRange,
  onJumpToBottom,
}: ConsoleLogViewportProps) {
  return (
    <Surface
      material="gaussian"
      blur={3.6}
      className="col-span-12 relative flex min-h-0 flex-1 flex-col overflow-hidden"
    >
      <ScrollArea
        innerRef={scrollerRef}
        tabIndex={0}
        data-dalamud-interactive=""
        onScroll={onScroll}
        onKeyDown={onKeyDown}
        className={
          'min-h-0 flex-1 overflow-x-hidden bg-[color:var(--ui-surface-console)] ' +
          'font-mono text-[11.5px] leading-[22px] outline-none select-text'
        }
      >
        {!hasSnapshot ? (
          <div className="space-y-1.5 p-3">
            {Array.from({ length: 6 }, (_, idx) => (
              <div key={idx} className="flex items-center gap-2">
                <Skeleton className="h-3.5 w-14 shrink-0" />
                <Skeleton className="h-3.5 w-10 shrink-0" />
                <Skeleton className="h-3.5 flex-1" />
              </div>
            ))}
          </div>
        ) : totalCount === 0 ? (
          <div className="flex h-full items-center justify-center px-4 text-xs text-[color:var(--ui-text-muted)]">
            {t.emptyState}
          </div>
        ) : (
          <div className="relative w-full" style={{ height: totalHeight }}>
            {Array.from({ length: Math.max(0, visEnd - visStart) }, (_, offset) => {
              const idx = visStart + offset;
              const entry = rowLookup.get(idx);
              const selected =
                selectionRange !== null && idx >= selectionRange[0] && idx <= selectionRange[1];

              if (!entry) {
                return (
                  <div
                    key={idx}
                    style={{ top: idx * ROW_HEIGHT, height: ROW_HEIGHT }}
                    className={
                      'absolute right-0 left-0 flex items-center px-3 text-[11px] ' +
                      'text-[color:var(--ui-text-muted)]'
                    }
                  >
                    {t.loadingRange}
                  </div>
                );
              }

              const lvl = LEVEL_BADGE[entry.level] ?? LEVEL_BADGE.Information;

              return (
                <div
                  key={idx}
                  data-log-index={idx}
                  style={{ top: idx * ROW_HEIGHT, height: ROW_HEIGHT }}
                  onPointerDown={(e) => {
                    if (e.button === 0 && !e.shiftKey) {
                      draggingAnchorRef.current = idx;
                    }
                  }}
                  onPointerEnter={() => {
                    if (draggingAnchorRef.current !== null) {
                      const anchor = draggingAnchorRef.current;
                      onSelectRange([Math.min(anchor, idx), Math.max(anchor, idx)]);
                    }
                  }}
                  onClick={(e) => onRowClick(idx, e.shiftKey)}
                  className={cn(
                    'absolute right-0 left-0 flex cursor-pointer items-center gap-2',
                    'border-b border-[color:var(--ui-border-subtle)] px-2.5 whitespace-nowrap',
                    selected
                      ? 'bg-[color:var(--ui-accent-soft)] text-[color:var(--ui-text)]'
                      : ROW_CLASS[entry.level],
                  )}
                >
                  <span className="w-[74px] shrink-0 text-[10.5px] tabular-nums text-[color:var(--ui-text-muted)]">
                    {entry.isMultiline ? '' : entry.timestamp}
                  </span>
                  <span
                    className={cn(
                      'w-8 shrink-0 rounded border px-1 text-center text-[9.5px] font-bold leading-4',
                      entry.isMultiline ? 'border-transparent bg-transparent text-transparent' : lvl.cls,
                    )}
                  >
                    {lvl.short}
                  </span>
                  {entry.source && (
                    <span
                      className={
                        'max-w-28 shrink-0 truncate rounded bg-[color:var(--ui-surface-control)] ' +
                        'px-1.5 text-[10px] text-[color:var(--ui-accent)]'
                      }
                    >
                      {entry.source}
                    </span>
                  )}
                  <span className="min-w-0 flex-1 truncate">
                    {renderHighlightedText(entry.line, activeHighlightRegex)}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </ScrollArea>

      <AnimatePresence>
        {(pausedScroll || !hostAutoScroll) && totalCount > 0 && (
          <motion.div
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 8 }}
            transition={SPRING_SNAPPY}
            className="absolute right-3 bottom-3 z-20"
          >
            <Button variant="pillBlue" size="xs" onClick={onJumpToBottom}>
              <ArrowDown className="size-3" />
              <span>{t.jumpToLatest}</span>
            </Button>
          </motion.div>
        )}
      </AnimatePresence>
    </Surface>
  );
}
