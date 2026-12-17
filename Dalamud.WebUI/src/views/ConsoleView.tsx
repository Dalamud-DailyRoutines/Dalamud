import { Badge, Button, Input, Select, Surface, TogglePill, Tooltip, WindowShell, cn } from '@dalamud-dr/ui';
import { useDalamudChannel } from '@dalamud-dr/webview/react';
import { Bug, Check, Copy, FileText, FolderOpen, Trash2 } from 'lucide-react';
import { type KeyboardEvent, useCallback, useEffect, useEffectEvent, useMemo, useRef, useState } from 'react';
import { WindowResizeHandle } from '@/components/WindowResizeHandle';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import { ConsoleCommandBar } from './console/ConsoleCommandBar';
import { ConsoleLogViewport } from './console/ConsoleLogViewport';
import { ConsoleOptionsPopover } from './console/ConsoleOptionsPopover';
import {
  type ConsoleRangeResponse,
  type ConsoleSnapshot,
  LOG_LEVELS,
  type LogEntryDto,
  type LogLevelName,
  OVERSCAN_ROWS,
  type PluginFilterDto,
  RANGE_FETCH_SIZE,
  ROW_HEIGHT,
} from './console/ConsoleTypes';
import { SourceFilterPopover } from './console/SourceFilterPopover';

export function ConsoleView({ messages }: { messages: UIMessages }) {
  const t = messages.console;
  const snapshot = useDalamudChannel<ConsoleSnapshot>('console.snapshot');

  const [filterInput, setFilterInput] = useState('');
  const [highlightInput, setHighlightInput] = useState('');
  const [pendingLimit, setPendingLimit] = useState(10000);
  const [selectedSource, setSelectedSource] = useState('DalamudInternal');
  const [pausedScroll, setPausedScroll] = useState(false);
  const [selectionRange, setSelectionRange] = useState<[number, number] | null>(null);
  const [copiedBanner, setCopiedBanner] = useState(false);

  const [commandText, setCommandText] = useState('');
  const [cmdStatus, setCmdStatus] = useState<boolean | null>(null);
  const [historyPos, setHistoryPos] = useState(-1);
  const [tabBase, setTabBase] = useState<string | null>(null);
  const [tabIndex, setTabIndex] = useState(0);

  const [viewportHeight, setViewportHeight] = useState(320);
  const [scrollTop, setScrollTop] = useState(0);
  const [fetchedRange, setFetchedRange] = useState<ConsoleRangeResponse | null>(null);

  const scrollerRef = useRef<HTMLDivElement | null>(null);
  const pendingFetchRef = useRef<number | null>(null);
  const anchorIndexRef = useRef<number | null>(null);
  const draggingAnchorRef = useRef<number | null>(null);
  const lastVersionRef = useRef<number>(-1);
  const syncedExternalFilterRef = useRef<string>('');
  const syncedExternalHighlightRef = useRef<string>('');
  const copiedTimerRef = useRef<number | null>(null);

  const totalCount = snapshot?.totalCount ?? 0;
  const rawCount = snapshot?.rawCount ?? 0;
  const minLevel = snapshot?.minLevel ?? 'Debug';
  const hostAutoScroll = snapshot?.autoScroll ?? true;
  const autoOpen = snapshot?.autoOpen ?? false;
  const linesPerSec = snapshot?.linesPerSec ?? 0;
  const showUncaught = snapshot?.showUncaughtExceptions ?? false;
  const pluginFilters = snapshot?.pluginFilters ?? [];
  const knownSources = snapshot?.knownSources ?? ['DalamudInternal'];
  const commandHistory = snapshot?.commandHistory ?? [];

  useEffect(() => {
    if (!snapshot) return;
    if (snapshot.textFilter !== syncedExternalFilterRef.current) {
      syncedExternalFilterRef.current = snapshot.textFilter;
      setFilterInput(snapshot.textFilter);
    }
    if (snapshot.textHighlight !== syncedExternalHighlightRef.current) {
      syncedExternalHighlightRef.current = snapshot.textHighlight;
      setHighlightInput(snapshot.textHighlight);
    }
    setPendingLimit(snapshot.logLinesLimit);
  }, [snapshot?.textFilter, snapshot?.textHighlight, snapshot?.logLinesLimit]);

  useEffect(() => {
    if (!knownSources.includes(selectedSource) && knownSources.length > 0) {
      setSelectedSource(knownSources[0]);
    }
  }, [knownSources, selectedSource]);

  useEffect(() => {
    const el = scrollerRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      setViewportHeight(entries[0]?.contentRect.height ?? 320);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const resolveLogIndex = (node: Node | null): number | null => {
      const el = node instanceof Element ? node : node?.parentElement;
      const row = el?.closest?.('[data-log-index]');
      if (!row) return null;
      const parsed = Number(row.getAttribute('data-log-index'));
      return Number.isFinite(parsed) ? parsed : null;
    };

    const handleSelectionChange = () => {
      const sel = window.getSelection();
      if (!sel || sel.isCollapsed || !scrollerRef.current) return;
      const inScroller =
        scrollerRef.current.contains(sel.anchorNode) ||
        scrollerRef.current.contains(sel.focusNode);
      if (!inScroller) return;
      const a = resolveLogIndex(sel.anchorNode);
      const b = resolveLogIndex(sel.focusNode);
      if (a !== null && b !== null) setSelectionRange([Math.min(a, b), Math.max(a, b)]);
      else if (a !== null) setSelectionRange([a, a]);
      else if (b !== null) setSelectionRange([b, b]);
    };

    const handlePointerUp = () => {
      draggingAnchorRef.current = null;
    };

    document.addEventListener('selectionchange', handleSelectionChange);
    window.addEventListener('pointerup', handlePointerUp);
    return () => {
      document.removeEventListener('selectionchange', handleSelectionChange);
      window.removeEventListener('pointerup', handlePointerUp);
    };
  }, []);

  const totalHeight = totalCount * ROW_HEIGHT;
  const visStart = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN_ROWS);
  const visibleCount = Math.ceil(viewportHeight / ROW_HEIGHT) + OVERSCAN_ROWS * 2;
  const visEnd = Math.min(totalCount, visStart + visibleCount);

  useEffect(() => {
    if (!snapshot) return;
    const shouldFollowBottom = hostAutoScroll && !pausedScroll;
    if (shouldFollowBottom && scrollerRef.current && snapshot.version !== lastVersionRef.current) {
      lastVersionRef.current = snapshot.version;
      const el = scrollerRef.current;
      const targetTop = Math.max(0, totalHeight - el.clientHeight);
      el.scrollTop = targetTop;
      setScrollTop(targetTop);
    }
  }, [snapshot?.version, totalHeight, hostAutoScroll, pausedScroll]);

  const activeHighlightRegex = useMemo(() => {
    const pattern = (highlightInput || filterInput).trim();
    if (!pattern) return null;
    try {
      return new RegExp(pattern, 'i');
    } catch {
      return null;
    }
  }, [highlightInput, filterInput]);

  const pushFilterUpdate = useCallback(
    (patch: {
      textFilter?: string;
      textHighlight?: string;
      minLevel?: LogLevelName;
      showUncaughtExceptions?: boolean;
      pluginFilters?: readonly PluginFilterDto[];
    }) => {
      void invokeSafe('console.setFilter', {
        textFilter: patch.textFilter ?? filterInput,
        textHighlight: patch.textHighlight ?? highlightInput,
        minLevel: patch.minLevel ?? minLevel,
        showUncaughtExceptions: patch.showUncaughtExceptions ?? showUncaught,
        pluginFilters: patch.pluginFilters ?? pluginFilters,
      });
    },
    [filterInput, highlightInput, minLevel, showUncaught, pluginFilters],
  );

  // Live logs can replace the snapshot every 50 ms. Only editing a filter should restart its timer.
  const commitFilter = useEffectEvent(() => {
    if (!snapshot) return;
    if (filterInput === snapshot.textFilter && highlightInput === snapshot.textHighlight) return;
    syncedExternalFilterRef.current = filterInput;
    syncedExternalHighlightRef.current = highlightInput;
    pushFilterUpdate({ textFilter: filterInput, textHighlight: highlightInput });
  });

  useEffect(() => {
    const timer = window.setTimeout(commitFilter, 150);
    return () => window.clearTimeout(timer);
  }, [filterInput, highlightInput]);

  useEffect(() => {
    if (!snapshot || totalCount === 0) return;
    const tailStart = snapshot.tailStart;
    const tailEnd = tailStart + snapshot.tailEntries.length;
    if (visStart >= tailStart && visEnd <= tailEnd) return;

    const cached = fetchedRange;
    const cacheCovers =
      cached &&
      cached.version === snapshot.version &&
      visStart >= cached.start &&
      visEnd <= cached.start + cached.entries.length;
    if (cacheCovers) return;

    if (pendingFetchRef.current !== null) {
      window.cancelAnimationFrame(pendingFetchRef.current);
    }

    pendingFetchRef.current = window.requestAnimationFrame(() => {
      pendingFetchRef.current = null;
      const reqStart = Math.max(0, visStart - 20);
      void invokeSafe<ConsoleRangeResponse>('console.getRange', {
        start: reqStart,
        count: RANGE_FETCH_SIZE,
      }).then((res) => {
        if (res) setFetchedRange(res);
      });
    });

    return () => {
      if (pendingFetchRef.current !== null) {
        window.cancelAnimationFrame(pendingFetchRef.current);
        pendingFetchRef.current = null;
      }
    };
  }, [visStart, visEnd, totalCount, snapshot, fetchedRange]);

  const rowLookup = useMemo(() => {
    const map = new Map<number, LogEntryDto>();
    if (fetchedRange && snapshot && fetchedRange.version === snapshot.version) {
      for (const entry of fetchedRange.entries) map.set(entry.index, entry);
    }
    if (snapshot) {
      for (const entry of snapshot.tailEntries) map.set(entry.index, entry);
    }
    return map;
  }, [fetchedRange, snapshot]);

  const handleScroll = () => {
    const el = scrollerRef.current;
    if (!el) return;
    const nextTop = el.scrollTop;
    setScrollTop(nextTop);
    const distFromBottom = el.scrollHeight - el.clientHeight - nextTop;
    if (distFromBottom > 28 && !pausedScroll) setPausedScroll(true);
    else if (distFromBottom <= 16 && pausedScroll) setPausedScroll(false);
  };

  const jumpToBottom = () => {
    const el = scrollerRef.current;
    if (!el) return;
    setPausedScroll(false);
    const targetTop = Math.max(0, totalHeight - el.clientHeight);
    el.scrollTop = targetTop;
    setScrollTop(targetTop);
    if (!hostAutoScroll) {
      void invokeSafe('console.setOptions', { autoScroll: true });
    }
  };

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== null) window.clearTimeout(copiedTimerRef.current);
    };
  }, []);

  const flashCopied = () => {
    if (copiedTimerRef.current !== null) window.clearTimeout(copiedTimerRef.current);
    setCopiedBanner(true);
    copiedTimerRef.current = window.setTimeout(() => {
      copiedTimerRef.current = null;
      setCopiedBanner(false);
    }, 1600);
  };

  const handleRowClick = (idx: number, shiftKey: boolean) => {
    if (shiftKey && anchorIndexRef.current !== null) {
      const a = Math.min(anchorIndexRef.current, idx);
      const b = Math.max(anchorIndexRef.current, idx);
      setSelectionRange([a, b]);
      return;
    }
    anchorIndexRef.current = idx;
    setSelectionRange((prev) => (prev && prev[0] === idx && prev[1] === idx ? null : [idx, idx]));
  };

  const copyRange = async (start: number, count: number) => {
    const res = await invokeSafe<{ copied?: number }>('console.copyLines', { start, count });
    if ((res?.copied ?? 0) > 0) flashCopied();
  };

  const handleViewportKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'Escape') {
      setSelectionRange(null);
      window.getSelection()?.removeAllRanges();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c' && selectionRange) {
      e.preventDefault();
      void copyRange(selectionRange[0], selectionRange[1] - selectionRange[0] + 1);
    }
  };

  const handleExecCommand = async () => {
    const cmd = commandText.trim();
    if (!cmd) return;
    const res = await invokeSafe<{ ok: boolean }>('console.execCommand', { command: cmd });
    if (res === undefined) {
      setCmdStatus(false);
      return;
    }
    setCmdStatus(res?.ok ?? true);
    setCommandText('');
    setHistoryPos(-1);
    setTabBase(null);
    setTabIndex(0);
    jumpToBottom();
  };

  const handleCommandKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      void handleExecCommand();
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (commandHistory.length === 0) return;
      const next = historyPos === -1 ? commandHistory.length - 1 : Math.max(0, historyPos - 1);
      setHistoryPos(next);
      setCommandText(commandHistory[next] ?? '');
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (historyPos === -1) return;
      const next = historyPos + 1;
      if (next >= commandHistory.length) {
        setHistoryPos(-1);
        setCommandText('');
      } else {
        setHistoryPos(next);
        setCommandText(commandHistory[next] ?? '');
      }
      return;
    }
    if (e.key === 'Tab') {
      e.preventDefault();
      const base = tabBase ?? commandText;
      if (tabBase === null) setTabBase(commandText);
      void invokeSafe<{ candidates: string[] }>('console.completeCommand', { prefix: base }).then(
        (res) => {
          const list = res?.candidates ?? [];
          if (list.length === 0) return;
          const idx = tabIndex % list.length;
          setCommandText(list[idx]);
          setTabIndex(idx + 1);
        },
      );
    }
  };

  const selectedCount = selectionRange ? selectionRange[1] - selectionRange[0] + 1 : 0;

  const headerOverflow = (
    <>
      <SourceFilterPopover
        t={t}
        knownSources={knownSources}
        selectedSource={selectedSource}
        onSelectSource={setSelectedSource}
        pluginFilters={pluginFilters}
        onPushFilters={(next) => pushFilterUpdate({ pluginFilters: next })}
      />
      <TogglePill
        size="sm"
        aria-label={t.uncaught}
          title={t.uncaught}
          active={showUncaught}
        onClick={() => pushFilterUpdate({ showUncaughtExceptions: !showUncaught })}
      >
        <Bug className="size-3.5" />
        <span className="lg:hidden xl:inline">{t.uncaught}</span>
      </TogglePill>
      <ConsoleOptionsPopover
        t={t}
        autoScroll={hostAutoScroll}
        autoOpen={autoOpen}
        pendingLimit={pendingLimit}
        onLimitChange={setPendingLimit}
      />
      <Tooltip content={t.copyFile} side="bottom">
        <Button
          variant="pill"
          size="sm"
          aria-label={t.copyFile}
          onClick={async () => {
            const res = await invokeSafe('console.copyLogFile');
            if (res !== undefined) flashCopied();
          }}
        >
          <FileText className="size-3.5" />
        </Button>
      </Tooltip>
      <Tooltip content={t.openFile} side="bottom">
        <Button
          variant="pill"
          size="sm"
          aria-label={t.openFile}
          onClick={() => void invokeSafe('console.openLogFile')}
        >
          <FolderOpen className="size-3.5" />
        </Button>
      </Tooltip>
    </>
  );

  return (
    <WindowShell
      title={t.title}
      gridCols={12}
      labels={messages.shell}
      overflowBreakpoint="lg"
      bodyClassName="webui-shell-body flex flex-col overflow-hidden"
      showFooter={false}
      headerActions={
        <div className="flex items-center gap-1.5" data-dalamud-no-drag="">
          <Select
            size="sm"
            align="end"
            value={minLevel}
            options={LOG_LEVELS.map((lvl) => ({ value: lvl, label: `${lvl}+` }))}
            onValueChange={(next) => pushFilterUpdate({ minLevel: next as LogLevelName })}
            className="min-w-24"
          />
          <Tooltip content={selectedCount > 0 ? t.copySelected : t.copyAll} side="bottom">
            <Button
              variant="secondary"
              size="sm"
              aria-label={selectedCount > 0 ? t.copySelected : t.copyAll}
              onClick={() =>
                selectedCount > 0 && selectionRange
                  ? void copyRange(selectionRange[0], selectedCount)
                  : void copyRange(Math.max(0, totalCount - 5000), Math.min(5000, totalCount))
              }
            >
              {copiedBanner ? (
                <Check className="size-3.5 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3.5" />
              )}
              <span className="hidden xl:inline">
                {selectedCount > 0 ? `${t.selectedCount} ${selectedCount}` : t.copyAll}
              </span>
            </Button>
          </Tooltip>
          <Tooltip content={t.clear} side="bottom">
            <Button
              variant="secondary"
              size="sm"
              aria-label={t.clear}
              onClick={() => {
                setSelectionRange(null);
                void invokeSafe('console.clear');
              }}
            >
              <Trash2 className="size-3.5" />
            </Button>
          </Tooltip>
        </div>
      }
      headerOverflow={headerOverflow}
    >
      <Surface
        material="acrylic"
        blur={4.0}
        noise={0}
        blurRounding={0}
        className="col-span-12 flex min-h-0 flex-1 flex-col overflow-hidden rounded-none border-0 bg-[color:var(--ui-surface-gaussian)]"
      >
      <div
        className={
          'flex shrink-0 flex-col gap-2 border-b border-[color:var(--ui-border-subtle)] ' +
          'px-3 py-2 sm:flex-row sm:items-center'
        }
      >
        <div className="relative flex min-w-0 flex-1 items-center gap-1.5">
          <Input
            value={filterInput}
            onChange={(e) => setFilterInput(e.target.value)}
            placeholder={t.searchPlaceholder}
            className={cn('h-8 text-xs', snapshot?.filterError && 'border-rose-500 focus:border-rose-500')}
          />
          {snapshot?.filterError && (
            <Badge variant="destructive" className="shrink-0">
              正则错误
            </Badge>
          )}
        </div>
        <div className="relative flex min-w-0 flex-1 items-center gap-1.5">
          <Input
            value={highlightInput}
            onChange={(e) => setHighlightInput(e.target.value)}
            placeholder={t.highlightPlaceholder}
            className={cn('h-8 text-xs', snapshot?.highlightError && 'border-rose-500 focus:border-rose-500')}
          />
          {snapshot?.highlightError && (
            <Badge variant="destructive" className="shrink-0">
              正则错误
            </Badge>
          )}
        </div>
        <div className="hidden shrink-0 items-center gap-2 font-mono text-xs tabular-nums text-[color:var(--ui-text-muted)] md:flex">
          <span>
            {totalCount}
            {totalCount !== rawCount ? `/${rawCount}` : ''}
            {t.linesUnit}
          </span>
          <span className="opacity-40">·</span>
          <span>{linesPerSec}/s</span>
          {copiedBanner && (
            <span className="font-sans text-emerald-600 dark:text-emerald-400">
              {t.copiedNotice}
            </span>
          )}
        </div>
      </div>

      <ConsoleLogViewport
        t={t}
        hasSnapshot={Boolean(snapshot)}
        totalCount={totalCount}
        totalHeight={totalHeight}
        visStart={visStart}
        visEnd={visEnd}
        rowLookup={rowLookup}
        selectionRange={selectionRange}
        activeHighlightRegex={activeHighlightRegex}
        pausedScroll={pausedScroll}
        hostAutoScroll={hostAutoScroll}
        scrollerRef={scrollerRef}
        draggingAnchorRef={draggingAnchorRef}
        onScroll={handleScroll}
        onKeyDown={handleViewportKeyDown}
        onRowClick={handleRowClick}
        onSelectRange={setSelectionRange}
        onJumpToBottom={jumpToBottom}
      />

      <ConsoleCommandBar
        t={t}
        commandText={commandText}
        cmdStatus={cmdStatus}
        onCommandChange={(next) => {
          setCommandText(next);
          setTabBase(null);
          setTabIndex(0);
        }}
        onKeyDown={handleCommandKeyDown}
        onSubmit={() => void handleExecCommand()}
      />
      </Surface>
      <WindowResizeHandle hint={messages.shell.resizeHint} />
    </WindowShell>
  );
}
