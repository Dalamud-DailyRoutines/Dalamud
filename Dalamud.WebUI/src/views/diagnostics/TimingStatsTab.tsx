import {
  Badge,
  Button,
  Input,
  Skeleton,
  Surface,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Tooltip,
} from '@dalamud-dr/ui';
import { RotateCcw } from 'lucide-react';
import { type UIMessages } from '@/i18n/messages';
import { DiagnosticsKpiCard } from './DiagnosticsKpiCard';
import { type DrawStatRow, type FrameworkStatRow } from './DiagnosticsTypes';

interface TimingStatsTabProps {
  mode: 'draw' | 'framework';
  hasSnapshot: boolean;
  t: UIMessages['diagnostics'];
  enabled: boolean;
  totalLastMs: number;
  totalAvgMs: number;
  collectiveAvgMs: number;
  drawRows: readonly DrawStatRow[];
  frameworkRows: readonly FrameworkStatRow[];
  search: string;
  onSearchChange: (next: string) => void;
  onToggle: (enabled: boolean) => void;
  onReset: () => void;
}

export function TimingStatsTab({
  mode,
  hasSnapshot,
  t,
  enabled,
  totalLastMs,
  totalAvgMs,
  collectiveAvgMs,
  drawRows,
  frameworkRows,
  search,
  onSearchChange,
  onToggle,
  onReset,
}: TimingStatsTabProps) {
  const toggleLabel = mode === 'draw' ? t.enableDrawTracking : t.enableFrameworkTracking;
  const rowsCount = mode === 'draw' ? drawRows.length : frameworkRows.length;

  return (
    <>
      <Surface
        material="acrylic"
        blur={3.2}
        noise={0.1}
        className="flex shrink-0 flex-wrap items-center gap-2.5 p-2.5"
      >
        <div
          className={
            'flex items-center gap-2.5 rounded-lg border border-[color:var(--ui-border-subtle)] ' +
            'bg-[color:var(--ui-surface-card)] px-3 py-1.5'
          }
        >
          <span className="text-sm font-medium text-[color:var(--ui-text)]">{toggleLabel}</span>
          <Switch checked={enabled} aria-label={toggleLabel} onCheckedChange={onToggle} />
        </div>
        {enabled && (
          <Button variant="secondary" size="sm" onClick={onReset}>
            <RotateCcw className="size-3.5" />
            <span>{t.reset}</span>
          </Button>
        )}
        <Input
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder={t.searchPlaceholder}
          className="h-9 min-w-36 flex-1 text-sm"
        />
      </Surface>

      {enabled && (
        <div className="@container grid shrink-0 grid-cols-12 gap-2">
          <div className="col-span-12 @sm:col-span-4">
            <DiagnosticsKpiCard label={t.totalLast} value={`${totalLastMs.toFixed(4)} ms`} />
          </div>
          <div className="col-span-12 @sm:col-span-4">
            <DiagnosticsKpiCard label={t.totalAvg} value={`${totalAvgMs.toFixed(4)} ms`} />
          </div>
          <div className="col-span-12 @sm:col-span-4">
            <DiagnosticsKpiCard label={t.collectiveAvg} value={`${collectiveAvgMs.toFixed(4)} ms`} />
          </div>
        </div>
      )}

      <Surface
        material="gaussian"
        blur={3.6}
        className="flex min-h-0 flex-1 flex-col overflow-hidden p-2"
      >
        {!hasSnapshot ? (
          <div className="space-y-2 p-2">
            {Array.from({ length: 5 }, (_, idx) => (
              <div key={idx} className="flex items-center justify-between gap-3">
                <Skeleton className="h-4 w-44" />
                <Skeleton className="h-4 w-20" />
                <Skeleton className="h-4 w-20" />
              </div>
            ))}
          </div>
        ) : !enabled ? (
          <div className="flex flex-1 items-center justify-center text-sm text-[color:var(--ui-text-muted)]">
            {t.trackingOffHint}
          </div>
        ) : rowsCount === 0 ? (
          <div className="flex flex-1 items-center justify-center text-sm text-[color:var(--ui-text-muted)]">
            {t.emptyRows}
          </div>
        ) : (
          <Table className="font-sans text-xs">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>{mode === 'draw' ? t.cols.plugin : t.cols.method}</TableHead>
                <TableHead className="text-right">{t.cols.last}</TableHead>
                <TableHead className="text-right">{t.cols.longest}</TableHead>
                <TableHead className="text-right">{t.cols.average}</TableHead>
                {mode === 'draw' && <TableHead className="text-right">{t.cols.leaks}</TableHead>}
              </TableRow>
            </TableHeader>
            <TableBody>
              {mode === 'draw'
                ? drawRows.map((row) => (
                    <TableRow key={row.internalName}>
                      <TableCell className="font-medium whitespace-nowrap">{row.pluginName}</TableCell>
                      <TableCell className="text-right font-mono tabular-nums whitespace-nowrap">
                        {row.lastMs.toFixed(4)} ms
                      </TableCell>
                      <TableCell className="text-right font-mono tabular-nums whitespace-nowrap text-amber-600 dark:text-amber-400">
                        {row.maxMs.toFixed(4)} ms
                      </TableCell>
                      <TableCell className="text-right font-mono tabular-nums whitespace-nowrap text-[color:var(--ui-accent)]">
                        {row.averageMs.toFixed(4)} ms
                      </TableCell>
                      <TableCell className="text-right">
                        <Tooltip
                          content={
                            `${t.leakedStyles}: ${row.leakedStyles}, ` +
                            `${t.leakedColors}: ${row.leakedColors}, ` +
                            `${t.leakedFonts}: ${row.leakedFonts}, ` +
                            `${t.leakedDisableds}: ${row.leakedDisableds}`
                          }
                          side="left"
                        >
                          <Badge variant={row.leakedStacks > 0 ? 'destructive' : 'outline'}>
                            {row.leakedStacks}
                          </Badge>
                        </Tooltip>
                      </TableCell>
                    </TableRow>
                  ))
                : frameworkRows.map((row) => (
                    <TableRow key={row.method}>
                      <TableCell className="max-w-xs font-mono">
                        <Tooltip content={row.method} side="top" triggerClassName="max-w-full">
                          <span className="truncate">{row.method}</span>
                        </Tooltip>
                      </TableCell>
                      <TableCell className="text-right font-mono tabular-nums whitespace-nowrap">
                        {row.lastMs.toFixed(4)} ms
                      </TableCell>
                      <TableCell className="text-right font-mono tabular-nums whitespace-nowrap text-amber-600 dark:text-amber-400">
                        {row.maxMs.toFixed(4)} ms
                      </TableCell>
                      <TableCell className="text-right font-mono tabular-nums whitespace-nowrap text-[color:var(--ui-accent)]">
                        {row.averageMs.toFixed(4)} ms
                      </TableCell>
                    </TableRow>
                  ))}
            </TableBody>
          </Table>
        )}
      </Surface>
    </>
  );
}
