import {
  Badge,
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
import { Copy } from 'lucide-react';
import { type UiMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import { type HookStatRow } from './DiagnosticsTypes';

interface HooksTabProps {
  hasSnapshot: boolean;
  t: UiMessages['diagnostics'];
  hookRows: readonly HookStatRow[];
  showDalamudHooks: boolean;
  search: string;
  onToggleDalamudHooks: (show: boolean) => void;
  onSearchChange: (next: string) => void;
}

export function HooksTab({
  hasSnapshot,
  t,
  hookRows,
  showDalamudHooks,
  search,
  onToggleDalamudHooks,
  onSearchChange,
}: HooksTabProps) {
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
            'flex items-center gap-2 rounded-lg border border-[color:var(--ui-border-subtle)] ' +
            'bg-[color:var(--ui-surface-card)] px-2.5 py-1'
          }
        >
          <span className="text-xs font-medium text-[color:var(--ui-text)]">
            {t.showDalamudHooks}
          </span>
          <Switch
            checked={showDalamudHooks}
            aria-label={t.showDalamudHooks}
            onCheckedChange={onToggleDalamudHooks}
          />
        </div>
        <Input
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder={t.searchPlaceholder}
          className="min-w-32 flex-1"
        />
        <Badge variant="outline" className="font-mono text-[10px] tabular-nums">
          {hookRows.length}
        </Badge>
      </Surface>

      <Surface
        material="gaussian"
        blur={3.6}
        className="flex min-h-0 flex-1 flex-col overflow-hidden p-2"
      >
        {!hasSnapshot ? (
          <div className="space-y-2 p-2">
            {Array.from({ length: 5 }, (_, idx) => (
              <div key={idx} className="flex items-center justify-between gap-3">
                <Skeleton className="h-4 w-56" />
                <Skeleton className="h-4 w-28" />
                <Skeleton className="h-4 w-16" />
              </div>
            ))}
          </div>
        ) : hookRows.length === 0 ? (
          <div className="flex flex-1 items-center justify-center text-xs text-[color:var(--ui-text-muted)]">
            {t.emptyRows}
          </div>
        ) : (
          <Table className="font-sans text-[11px]">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>{t.cols.detour}</TableHead>
                <TableHead>{t.cols.address}</TableHead>
                <TableHead>{t.cols.status}</TableHead>
                <TableHead>{t.cols.backend}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {hookRows.map((row) => (
                <TableRow key={row.guid}>
                  <TableCell className="max-w-xs font-mono">
                    <Tooltip content={row.detour} side="top" triggerClassName="max-w-full">
                      <div className="truncate text-[color:var(--ui-text)]">{row.detour}</div>
                    </Tooltip>
                    <div className="truncate font-sans text-[10px] text-[color:var(--ui-text-muted)]">
                      {row.assembly}
                    </div>
                  </TableCell>
                  <TableCell className="font-mono tabular-nums">
                    <div className="flex flex-col gap-0.5">
                      {row.addressHex && (
                        <button
                          type="button"
                          data-dalamud-interactive=""
                          onClick={() => void invokeSafe('diag.hooks.copy', { text: row.addressHex })}
                          className={
                            'inline-flex cursor-pointer items-center gap-1 text-left ' +
                            'text-[color:var(--ui-accent)] hover:underline'
                          }
                        >
                          <Copy className="size-2.5 shrink-0" />
                          <span>{row.addressHex}</span>
                        </button>
                      )}
                      {row.moduleOffset && (
                        <button
                          type="button"
                          data-dalamud-interactive=""
                          onClick={() => void invokeSafe('diag.hooks.copy', { text: row.moduleOffset })}
                          className={
                            'inline-flex cursor-pointer items-center gap-1 text-left ' +
                            'text-[10px] text-[color:var(--ui-text-muted)] hover:text-[color:var(--ui-text)]'
                          }
                        >
                          <Copy className="size-2.5 shrink-0" />
                          <span>{row.moduleOffset}</span>
                        </button>
                      )}
                    </div>
                  </TableCell>
                  <TableCell>
                    <Badge variant={row.status === 'Enabled' ? 'secondary' : 'outline'}>
                      {row.status}
                    </Badge>
                  </TableCell>
                  <TableCell className="font-mono text-[color:var(--ui-text-muted)]">
                    {row.backend}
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
