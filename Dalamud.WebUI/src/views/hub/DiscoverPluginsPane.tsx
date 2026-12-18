import {
  Badge,
  Button,
  Input,
  Skeleton,
  TogglePill,
  Tooltip,
  cn,
} from '@dalamud-dr/ui';
import { AlertTriangle, Check, ChevronDown, Download, ExternalLink, RefreshCw } from 'lucide-react';
import { useMemo, useState } from 'react';
import { PluginAvatar } from '@/components/PluginAvatar';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import { formatDownloadCount } from '@/utils/format';
import { HubScrollArea } from './HubScrollArea';
import { PluginRowSlot } from './PluginRowSlot';
import type { AvailablePluginDto, HubBusyState, HubPluginsSnapshot } from './types';

interface DiscoverPluginsPaneProps {
  options: ReturnType<typeof useDiscoverOptions>;
  messages: UIMessages;
  snapshot: HubPluginsSnapshot | undefined;
  searchText: string;
  onSearchChange: (text: string) => void;
  busyState: HubBusyState | undefined;
}

const PAGE_LIMIT = 80;
const GROUP_PAGE_LIMIT = 40;

function formatUnixDate(ts: number): string {
  if (!ts || !Number.isFinite(ts)) return '';
  const ms = ts > 1e12 ? ts : ts * 1000;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '';
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

export function useDiscoverOptions() {
  const [hideInstalled, setHideInstalled] = useState(false);
  const [showUnsupported, setShowUnsupported] = useState(false);
  const [groupByRepo, setGroupByRepo] = useState(false);
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [pageSize, setPageSize] = useState(PAGE_LIMIT);
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});
  const [groupLimits, setGroupLimits] = useState<Record<string, number>>({});

  return {
    hideInstalled, setHideInstalled,
    showUnsupported, setShowUnsupported,
    groupByRepo, setGroupByRepo,
    expandedKey, setExpandedKey,
    pageSize, setPageSize,
    collapsedGroups, setCollapsedGroups,
    groupLimits, setGroupLimits,
  };
}

export function DiscoverPluginsPane({
  options,
  messages,
  snapshot,
  searchText,
  onSearchChange,
  busyState,
}: DiscoverPluginsPaneProps) {
  const t = messages.hub.discover;
  const {
    hideInstalled, setHideInstalled,
    showUnsupported, setShowUnsupported,
    groupByRepo, setGroupByRepo,
    expandedKey, setExpandedKey,
    pageSize, setPageSize,
    collapsedGroups, setCollapsedGroups,
    groupLimits, setGroupLimits,
  } = options;

  const available = snapshot?.available ?? [];
  const hasSearch = searchText.trim().length > 0;

  const filtered = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    const list = available.filter((p) => {
      if (hideInstalled && p.isInstalled) return false;
      if (!showUnsupported && !p.isSupported) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.internalName.toLowerCase().includes(q) ||
        (p.author?.toLowerCase().includes(q) ?? false) ||
        (p.punchline?.toLowerCase().includes(q) ?? false) ||
        p.tags.some((tag) => tag.toLowerCase().includes(q))
      );
    });

    list.sort((a, b) => a.name.localeCompare(b.name));
    return list;
  }, [available, hideInstalled, showUnsupported, searchText]);

  const groupedRepos = useMemo(() => {
    if (!groupByRepo) return [];
    const map = new Map<string, AvailablePluginDto[]>();
    for (const plugin of filtered) {
      const key = plugin.repoUrl || '';
      const bucket = map.get(key);
      if (bucket) bucket.push(plugin);
      else map.set(key, [plugin]);
    }
    return [...map.entries()]
      .map(([repoUrl, items]) => ({
        repoUrl,
        items,
      }))
      .sort((a, b) => a.repoUrl.localeCompare(b.repoUrl));
  }, [filtered, groupByRepo]);

  const visible = filtered.slice(0, pageSize);

  const failedRepos = snapshot?.failedRepos ?? [];
  const reposReady = snapshot?.reposReady ?? true;
  const globalBusy = Boolean(busyState?.busy && busyState.target === null);
  const showLoading = available.length === 0 && !reposReady && !hasSearch;

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div className="flex shrink-0 flex-col gap-2.5 border-b border-[color:var(--ui-border-subtle)] px-4 py-3">
        <Input
          value={searchText}
          onChange={(e) => {
            onSearchChange(e.target.value);
            setPageSize(PAGE_LIMIT);
          }}
          placeholder={t.searchPlaceholder}
          className="h-9 text-sm"
        />

        <div className="flex flex-wrap items-center gap-2">
          <TogglePill size="sm" active={hideInstalled} onClick={() => setHideInstalled((v) => !v)}>
            <span>{t.hideInstalled}</span>
          </TogglePill>
          <TogglePill size="sm" active={showUnsupported} onClick={() => setShowUnsupported((v) => !v)}>
            <span>{t.showUnsupported}</span>
          </TogglePill>
          <TogglePill size="sm" active={groupByRepo} onClick={() => setGroupByRepo((v) => !v)}>
            <span>{t.groupByRepo}</span>
          </TogglePill>
          <span className="ml-auto text-xs tabular-nums text-[color:var(--ui-text-muted)]">
            {t.countSummary.replace('{count}', String(filtered.length))}
          </span>
        </div>
      </div>

      <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
        {failedRepos.length > 0 && (
          <div
            className={
              'mx-4 mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg ' +
              'border border-amber-500/40 bg-amber-500/15 px-3 py-2 text-xs text-[color:var(--ui-text)]'
            }
          >
            <div className="flex min-w-0 flex-1 items-center gap-2">
              <AlertTriangle className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <Tooltip content={failedRepos.join('\n')} side="bottom" triggerClassName="min-w-0 flex-1">
                <span className="truncate">
                  {failedRepos.length}
                  {t.failedRepos}: {failedRepos[0]}
                </span>
              </Tooltip>
            </div>
            <Button
              variant="secondary"
              size="sm"
              disabled={globalBusy}
              onClick={() => void invokeSafe('hub.plugins.retryFailedRepos')}
            >
              <RefreshCw className="size-3.5" />
              <span>{t.retry}</span>
            </Button>
          </div>
        )}

        <HubScrollArea page={groupByRepo ? 'repos' : 'discover'} className="min-h-0 flex-1">
          {!snapshot || (filtered.length === 0 && showLoading) ? (
            <div className="divide-y divide-[color:var(--ui-border-subtle)]">
              {Array.from({ length: 5 }, (_, idx) => (
                <div key={idx} className="flex items-center justify-between gap-4 px-4 py-3.5">
                  <div className="flex min-w-0 flex-1 items-center gap-3.5">
                    <Skeleton className="size-14 shrink-0 rounded-lg" />
                    <div className="min-w-0 flex-1 space-y-2">
                      <Skeleton className="h-4 w-44" />
                      <Skeleton className="h-3.5 w-72 max-w-full" />
                      <Skeleton className="h-3 w-40" />
                    </div>
                  </div>
                  <Skeleton className="h-8 w-20 shrink-0 rounded-full" />
                </div>
              ))}
            </div>
          ) : filtered.length === 0 ? (
            <div className="flex h-44 items-center justify-center text-sm text-[color:var(--ui-text-muted)]">
              {t.empty}
            </div>
          ) : groupByRepo ? (
            <div className="divide-y divide-[color:var(--ui-border)]">
              {groupedRepos.map((group, groupIndex) => {
                const collapsed = !hasSearch && Boolean(collapsedGroups[group.repoUrl]);
                const limit = groupLimits[group.repoUrl] ?? GROUP_PAGE_LIMIT;
                const groupItems = hasSearch ? group.items : group.items.slice(0, limit);
                return (
                  <div key={group.repoUrl || 'unknown'}>
                    <button
                      type="button"
                      data-dalamud-interactive=""
                      onClick={() =>
                        setCollapsedGroups((cur) => ({
                          ...cur,
                          [group.repoUrl]: !cur[group.repoUrl],
                        }))
                      }
                      className={
                        'flex w-full cursor-pointer items-center justify-between gap-2 ' +
                        'bg-[color:var(--ui-surface-control)] px-4 py-2.5 text-left ' +
                        'transition-colors hover:bg-[color:var(--ui-surface-card-hover)]'
                      }
                    >
                      <div className="flex min-w-0 flex-1 items-center gap-2">
                        <ChevronDown
                          className={cn(
                            'size-4 shrink-0 text-[color:var(--ui-text-muted)] transition-transform duration-150',
                            collapsed && '-rotate-90',
                          )}
                        />
                        <span className="truncate font-mono text-xs font-semibold text-[color:var(--ui-text)]">
                          {group.repoUrl || t.unknownRepo}
                        </span>
                      </div>
                      <span className="shrink-0 font-mono text-xs tabular-nums text-[color:var(--ui-text-muted)]">
                        {group.items.length}
                      </span>
                    </button>

                    {!collapsed && (
                      <div className="divide-y divide-[color:var(--ui-border-subtle)] border-t border-[color:var(--ui-border-subtle)]">
                        {groupItems.map((plugin, index) => {
                          const key = `${plugin.repoUrl}::${plugin.internalName}`;
                          const rowBusy = Boolean(
                            busyState?.busy &&
                              (busyState.target === null || busyState.target === plugin.internalName),
                          );
                          return (
                            <PluginRowSlot
                              iconUrl={plugin.iconUrl}
                              key={key}
                              initial={groupIndex === 0 && index < 8}
                              expanded={expandedKey === key}
                              estimatedHeight={110}
                            >
                              <DiscoverPluginRow
                                plugin={plugin}
                                t={t}
                                busy={rowBusy}
                                expanded={expandedKey === key}
                                onToggleExpand={() =>
                                  setExpandedKey((cur) => (cur === key ? null : key))
                                }
                              />
                            </PluginRowSlot>
                          );
                        })}
                        {!hasSearch && group.items.length > groupItems.length && (
                          <div className="flex justify-center py-2.5">
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() =>
                                setGroupLimits((cur) => ({
                                  ...cur,
                                  [group.repoUrl]: (cur[group.repoUrl] ?? GROUP_PAGE_LIMIT) + GROUP_PAGE_LIMIT,
                                }))
                              }
                            >
                              {t.showMore} ({group.items.length - groupItems.length})
                            </Button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="divide-y divide-[color:var(--ui-border-subtle)]">
              {visible.map((plugin, index) => {
                const key = `${plugin.repoUrl}::${plugin.internalName}`;
                const rowBusy = Boolean(
                  busyState?.busy && (busyState.target === null || busyState.target === plugin.internalName),
                );
                return (
                  <PluginRowSlot
                    iconUrl={plugin.iconUrl}
                    key={key}
                    initial={index < 8}
                    expanded={expandedKey === key}
                    estimatedHeight={110}
                  >
                    <DiscoverPluginRow
                      plugin={plugin}
                      t={t}
                      busy={rowBusy}
                      expanded={expandedKey === key}
                      onToggleExpand={() => setExpandedKey((cur) => (cur === key ? null : key))}
                    />
                  </PluginRowSlot>
                );
              })}
              {filtered.length > visible.length && (
                <div className="flex justify-center py-3">
                  <Button variant="secondary" size="sm" onClick={() => setPageSize((s) => s + PAGE_LIMIT)}>
                    +{Math.min(PAGE_LIMIT, filtered.length - visible.length)} ({filtered.length - visible.length})
                  </Button>
                </div>
              )}
            </div>
          )}
        </HubScrollArea>
      </div>
    </div>
  );
}

function DiscoverPluginRow({
  plugin,
  t,
  busy,
  expanded,
  onToggleExpand,
}: {
  plugin: AvailablePluginDto;
  t: UIMessages['hub']['discover'];
  busy: boolean;
  expanded: boolean;
  onToggleExpand: () => void;
}) {
  const updatedDate = formatUnixDate(plugin.lastUpdate);

  return (
    <div
      className={cn(
        'px-4 py-3.5 transition-colors hover:bg-[color:var(--ui-surface-card-hover)]',
        !plugin.isSupported && 'opacity-65',
      )}
    >
      <div className="flex items-start gap-3.5">
        <button
          type="button"
          data-dalamud-interactive=""
          onClick={onToggleExpand}
          className="flex min-w-0 flex-1 cursor-pointer items-start gap-3.5 text-left"
        >
          <PluginAvatar name={plugin.name} iconUrl={plugin.iconUrl} size={56} className="mt-0.5" />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
              <span className="text-lg font-bold leading-tight text-[color:var(--ui-text)]">
                {plugin.name}
              </span>
              <span className="font-mono text-xs font-normal text-[color:var(--ui-text-muted)]">
                v{plugin.version}
              </span>
              {plugin.isInstalled && (
                <span
                  className={
                    'inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-1.5 py-0.5 ' +
                    'text-[11px] font-medium text-emerald-700 dark:text-emerald-400'
                  }
                >
                  <Check className="size-3" />
                  <span>{t.installedTag}</span>
                </span>
              )}
              {!plugin.isSupported && (
                <Badge variant="destructive" className="text-[11px]">
                  {t.unsupportedTag}
                </Badge>
              )}
            </div>
            <p className="mt-1 text-sm leading-snug text-[color:var(--ui-text)]/90">
              {plugin.punchline || plugin.internalName}
            </p>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-[color:var(--ui-text-muted)]">
              {plugin.author && <span className="font-medium text-[color:var(--ui-text)]/75">{plugin.author}</span>}
              {plugin.downloadCount > 0 && (
                <span className="tabular-nums">
                  {formatDownloadCount(plugin.downloadCount)}
                  {t.downloads}
                </span>
              )}
              {updatedDate && (
                <span className="hidden tabular-nums sm:inline">
                  {t.updatedAt} {updatedDate}
                </span>
              )}
            </div>
          </div>
          <ChevronDown
            className={cn(
              'mt-1.5 size-4 shrink-0 text-[color:var(--ui-text-muted)] transition-transform duration-150',
              expanded && 'rotate-180',
            )}
          />
        </button>

        <div className="mt-0.5 flex shrink-0 items-center gap-2">
          {!plugin.isInstalled && (
            <Button
              variant="pillBlue"
              size="sm"
              disabled={busy || !plugin.isSupported}
              onClick={() =>
                void invokeSafe('hub.plugins.install', {
                  internalName: plugin.internalName,
                  repoUrl: plugin.repoUrl,
                  useTesting: plugin.isTestingExclusive,
                })
              }
            >
              <Download className="size-3.5" />
              <span>{t.install}</span>
            </Button>
          )}
          {!plugin.isInstalled && plugin.canUseTesting && plugin.testingVersion && !plugin.isTestingExclusive && (
            <Tooltip content={t.installTesting} side="top">
              <Button
                variant="pill"
                size="sm"
                disabled={busy}
                aria-label={`${t.installTesting} v${plugin.testingVersion}`}
                onClick={() =>
                  void invokeSafe('hub.plugins.install', {
                    internalName: plugin.internalName,
                    repoUrl: plugin.repoUrl,
                    useTesting: true,
                  })
                }
              >
                <Download className="size-3.5" />
                <span className="font-mono tabular-nums">v{plugin.testingVersion}</span>
              </Button>
            </Tooltip>
          )}
        </div>
      </div>

      {expanded && (
        <div
          className={
            'mt-3 ml-[70px] space-y-2.5 border-t border-[color:var(--ui-border-subtle)] pt-3 ' +
            'text-xs text-[color:var(--ui-text-muted)]'
          }
        >
          {plugin.description && (
            <p className="text-sm leading-relaxed text-[color:var(--ui-text)]/90">{plugin.description}</p>
          )}
          {plugin.tags.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span>{t.tagsLabel}:</span>
              {plugin.tags.map((tag) => (
                <span
                  key={tag}
                  className="rounded-md bg-[color:var(--ui-surface-control)] px-2 py-0.5 text-xs text-[color:var(--ui-text)]/85"
                >
                  {tag}
                </span>
              ))}
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1">
              <span>
                {t.internalNameLabel}:{' '}
                <span className="font-mono text-[color:var(--ui-text)]">{plugin.internalName}</span>
              </span>
              {plugin.repoUrl && (
                <span className="truncate">
                  {t.repoLabel}:{' '}
                  <span className="font-mono text-[color:var(--ui-text)]">{plugin.repoUrl}</span>
                </span>
              )}
            </div>
            {plugin.projectUrl && /^https?:\/\//i.test(plugin.projectUrl) && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => void invokeSafe('hub.action.openUrl', { url: plugin.projectUrl })}
              >
                <ExternalLink className="size-3.5" />
                <span>{t.repoPage}</span>
              </Button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
