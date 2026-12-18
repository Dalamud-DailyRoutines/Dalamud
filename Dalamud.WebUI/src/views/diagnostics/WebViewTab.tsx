import {
  Badge,
  Button,
  Input,
  Skeleton,
  Surface,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Tooltip,
} from '@dalamud-dr/ui';
import { Trash2 } from 'lucide-react';
import { type UIMessages } from '@/i18n/messages';
import { DiagnosticsKpiCard } from './DiagnosticsKpiCard';
import {
  type WebViewGCSummaryDto,
  type WebViewWindowRow,
  type WebViewWindowStateKind,
} from './DiagnosticsTypes';

interface WebViewTabProps {
  hasSnapshot: boolean;
  t: UIMessages['diagnostics'];
  webView: WebViewGCSummaryDto | undefined;
  search: string;
  onSearchChange: (next: string) => void;
  onRunGC: () => void;
  onReclaimWindow: (surfaceId: string) => void;
}

function formatSec(ms: number): string {
  const sec = Math.max(1, Math.ceil(ms / 1000));
  return `${sec}s`;
}

function resolveStateBadgeVariant(
  state: WebViewWindowStateKind,
): 'secondary' | 'destructive' | 'outline' {
  if (state === 'visible') return 'secondary';
  if (state === 'closing') return 'destructive';
  return 'outline';
}

function StateBadgeContent({
  row,
  labels,
}: {
  row: WebViewWindowRow;
  labels: UIMessages['diagnostics']['webview'];
}) {
  if (row.state === 'closing') {
    return (
      <span className="inline-flex items-center gap-1 whitespace-nowrap">
        <span className="font-sans">{labels.stateClosing}</span>
        <span className="font-mono tabular-nums">{formatSec(row.gcRemainingMs)}</span>
      </span>
    );
  }
  const text =
    row.state === 'visible'
      ? labels.stateVisible
      : row.state === 'hidden'
        ? labels.stateHidden
        : labels.stateDormant;
  return <span className="whitespace-nowrap font-sans">{text}</span>;
}

export function WebViewTab({
  hasSnapshot,
  t,
  webView,
  search,
  onSearchChange,
  onRunGC,
  onReclaimWindow,
}: WebViewTabProps) {
  const wv = t.webview;
  const rows = webView?.windows ?? [];
  const q = search.trim().toLowerCase();
  const filtered = q ? rows.filter((r) => r.title.toLowerCase().includes(q)) : rows;
  const canRunGC =
    rows.some((r) => !r.isOpen && !r.isDormant) ||
    Boolean(webView && webView.hostRunning && webView.activeSurfaceCount === 0);

  const surfaceSec = Math.max(1, Math.round((webView?.surfaceGraceMs ?? 30_000) / 1000));
  const hostSec = Math.max(1, Math.round((webView?.hostGraceMs ?? 30_000) / 1000));
  const policyHint = wv.gcPolicyHint
    .replace('{surfaceSec}', String(surfaceSec))
    .replace('{hostSec}', String(hostSec));

  const hostStatusValue = !webView ? (
    <Skeleton className="mt-1 h-4 w-16" />
  ) : !webView.hostRunning ? (
    <span>{wv.hostStopped}</span>
  ) : webView.hostIdleRemainingMs > 0 ? (
    <span className="inline-flex items-center gap-1">
      <span>{wv.hostIdleCountdown}</span>
      <span className="font-mono tabular-nums">{formatSec(webView.hostIdleRemainingMs)}</span>
    </span>
  ) : (
    <span>{wv.hostRunning}</span>
  );

  return (
    <>
      <Surface
        material="acrylic"
        blur={3.2}
        noise={0.1}
        className="flex shrink-0 flex-wrap items-center gap-2.5 p-2.5"
      >
        <Input
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder={wv.searchPlaceholder}
          className="h-9 min-w-36 flex-1 text-sm"
        />
        <Tooltip content={policyHint} side="bottom">
          <Button variant="pillBlue" size="sm" disabled={!canRunGC} onClick={onRunGC}>
            <Trash2 className="size-3.5" />
            <span>{wv.runGC}</span>
          </Button>
        </Tooltip>
      </Surface>

      <div className="@container grid shrink-0 grid-cols-12 gap-2">
        <div className="col-span-12 @sm:col-span-4">
          <DiagnosticsKpiCard label={wv.hostStatus} value={hostStatusValue} mono={false} />
        </div>
        <div className="col-span-12 @sm:col-span-4">
          <DiagnosticsKpiCard
            label={wv.activeSurfaces}
            value={webView ? webView.activeSurfaceCount : <Skeleton className="mt-1 h-4 w-8" />}
          />
        </div>
        <div className="col-span-12 @sm:col-span-4">
          <DiagnosticsKpiCard
            label={wv.totalWindows}
            value={webView ? rows.length : <Skeleton className="mt-1 h-4 w-8" />}
          />
        </div>
      </div>

      <Surface
        material="gaussian"
        blur={3.6}
        className="flex min-h-0 flex-1 flex-col overflow-hidden p-2"
      >
        {!hasSnapshot ? (
          <div className="space-y-2 p-2">
            {Array.from({ length: 4 }, (_, idx) => (
              <div key={idx} className="flex items-center justify-between gap-3">
                <Skeleton className="h-4 w-44" />
                <Skeleton className="h-4 w-24" />
                <Skeleton className="h-4 w-16" />
              </div>
            ))}
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex flex-1 items-center justify-center text-sm text-[color:var(--ui-text-muted)]">
            {t.emptyRows}
          </div>
        ) : (
          <Table className="font-sans text-xs">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>{wv.cols.window}</TableHead>
                <TableHead>{wv.cols.state}</TableHead>
                <TableHead className="text-right">{wv.cols.size}</TableHead>
                <TableHead className="text-right">{wv.cols.frames}</TableHead>
                <TableHead className="text-right">{wv.cols.copyMs}</TableHead>
                <TableHead className="text-right">{wv.cols.action}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((row) => (
                <TableRow key={row.surfaceId}>
                  <TableCell className="max-w-xs font-medium">
                    <Tooltip content={row.title} side="top" triggerClassName="max-w-full">
                      <span className="truncate">{row.title}</span>
                    </Tooltip>
                  </TableCell>
                  <TableCell>
                    <Badge variant={resolveStateBadgeVariant(row.state)} className="whitespace-nowrap">
                      <StateBadgeContent row={row} labels={wv} />
                    </Badge>
                  </TableCell>
                  <TableCell className="text-right font-mono tabular-nums">
                    {row.width}x{row.height}
                  </TableCell>
                  <TableCell className="text-right font-mono tabular-nums">
                    {row.capturedFrames.toLocaleString()}
                  </TableCell>
                  <TableCell className="text-right font-mono tabular-nums whitespace-nowrap text-[color:var(--ui-accent)]">
                    {row.lastCopyMs.toFixed(2)} ms
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="flex min-h-7 items-center justify-end">
                      {!row.isOpen && !row.isDormant && (
                        <Button variant="secondary" size="sm" onClick={() => onReclaimWindow(row.surfaceId)}>
                          {wv.reclaimBtn}
                        </Button>
                      )}
                    </div>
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
