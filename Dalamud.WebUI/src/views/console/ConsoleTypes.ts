export type LogLevelName = 'Verbose' | 'Debug' | 'Information' | 'Warning' | 'Error' | 'Fatal';

export interface LogEntryDto {
  readonly index: number;
  readonly timestamp: string;
  readonly level: LogLevelName;
  readonly source: string | null;
  readonly line: string;
  readonly isMultiline: boolean;
  readonly hasException: boolean;
}

export interface PluginFilterDto {
  readonly source: string;
  readonly level: LogLevelName;
  readonly filter: string;
  readonly filterError?: string | null;
}

export interface ConsoleSnapshot {
  readonly firstRowId: number;
  readonly version: number;
  readonly totalCount: number;
  readonly rawCount: number;
  readonly minLevel: LogLevelName;
  readonly autoScroll: boolean;
  readonly autoOpen: boolean;
  readonly logLinesLimit: number;
  readonly linesPerSec: number;
  readonly textFilter: string;
  readonly textHighlight: string;
  readonly filterError: string | null;
  readonly highlightError: string | null;
  readonly showUncaughtExceptions: boolean;
  readonly pluginFilters: readonly PluginFilterDto[];
  readonly knownSources: readonly string[];
  readonly commandHistory: readonly string[];
  readonly tailStart: number;
  readonly tailEntries: readonly LogEntryDto[];
}

export interface ConsoleRangeResponse {
  readonly version: number;
  readonly totalCount: number;
  readonly start: number;
  readonly entries: readonly LogEntryDto[];
}

export const LOG_LEVELS: readonly LogLevelName[] = [
  'Verbose',
  'Debug',
  'Information',
  'Warning',
  'Error',
  'Fatal',
];

export const ROW_HEIGHT = 28;
export const OVERSCAN_ROWS = 12;
export const RANGE_FETCH_SIZE = 140;

export const LEVEL_BADGE: Record<LogLevelName, { short: string; cls: string }> = {
  Verbose: {
    short: 'VRB',
    cls:
      'text-[color:var(--ui-text-muted)] bg-[color:var(--ui-surface-control)] ' +
      'border-[color:var(--ui-border)]',
  },
  Debug: {
    short: 'DBG',
    cls: 'text-sky-600 dark:text-sky-400 bg-sky-500/15 border-sky-500/30',
  },
  Information: {
    short: 'INF',
    cls: 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/15 border-emerald-500/30',
  },
  Warning: {
    short: 'WRN',
    cls: 'text-amber-600 dark:text-amber-400 bg-amber-500/18 border-amber-500/35',
  },
  Error: {
    short: 'ERR',
    cls: 'text-rose-600 dark:text-rose-400 bg-rose-500/20 border-rose-500/45',
  },
  Fatal: {
    short: 'FTL',
    cls: 'text-red-600 dark:text-red-400 bg-red-600/25 border-red-500/55',
  },
};

export const ROW_CLASS: Record<LogLevelName, string> = {
  Verbose: 'text-[color:var(--ui-text-muted)]',
  Debug: 'text-[color:var(--ui-text)] opacity-90',
  Information: 'text-[color:var(--ui-text)]',
  Warning: 'bg-amber-500/12 text-amber-700 dark:text-amber-300',
  Error: 'bg-rose-500/14 text-rose-700 dark:text-rose-300',
  Fatal: 'bg-red-600/20 text-red-700 dark:text-red-300',
};
