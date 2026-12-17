import {
  Badge,
  Button,
  Input,
  ScrollArea,
  SegmentedControl,
  Skeleton,
  Surface,
  TogglePill,
  Tooltip,
  cn,
} from '@dalamud-dr/ui';
import { AlertTriangle, Check, ChevronDown, Download, ExternalLink, RefreshCw } from 'lucide-react';
import { useMemo, useState } from 'react';
import { PluginAvatar } from '@/components/PluginAvatar';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { AvailablePluginDto, HubBusyState, HubPluginsSnapshot } from './types';

type DiscoverSort = 'downloads' | 'updated' | 'name';

interface DiscoverPluginsPaneProps {
  messages: UIMessages;
  snapshot: HubPluginsSnapshot | undefined;
  searchText: string;
  onSearchChange: (text: string) => void;
  busyState: HubBusyState | undefined;
}

const PAGE_LIMIT = 80;
const GROUP_PAGE_LIMIT = 40;

export function DiscoverPluginsPane({
  messages,
  snapshot,
  searchText,
  onSearchChange,
  busyState,
}: DiscoverPluginsPaneProps) {
  const t = messages.hub.discover;
  const [hideInstalled, setHideInstalled] = useState(false);
  const [showUnsupported, setShowUnsupported] = useState(false);
  const [groupByRepo, setGroupByRepo] = useState(false);
  const [sortBy, setSortBy] = useState<DiscoverSort>('downloads');
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [pageSize, setPageSize] = useState(PAGE_LIMIT);
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});
  const [groupLimits, setGroupLimits] = useState<Record<string, number>>({});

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

    list.sort((a, b) => {
      if (sortBy === 'downloads') return b.downloadCount - a.downloadCount;
      if (sortBy === 'updated') return b.lastUpdate - a.lastUpdate;
      return a.name.localeCompare(b.name);
    });
    return list;
  }, [available, hideInstalled, showUnsupported, searchText, sortBy]);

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
      .sort((a, b) => b.items.length - a.items.length || a.repoUrl.localeCompare(b.repoUrl));
  }, [filtered, groupByRepo]);

  const visible = filtered.slice(0, pageSize);

  const failedRepos = snapshot?.failedRepos ?? [];
  const reposReady = snapshot?.reposReady ?? true;
  const globalBusy = Boolean(busyState?.busy && busyState.target === null);
  const showLoading = available.length === 0 && !reposReady && !hasSearch;

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2.5 overflow-hidden">
      <Surface material="acrylic" blur={3.2} noise={0.1} className="flex shrink-0 flex-col gap-2 p-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            value={searchText}
            onChange={(e) => {
              onSearchChange(e.target.value);
              setPageSize(PAGE_LIMIT);
            }}
            placeholder={t.searchPlaceholder}
            className="min-w-32 flex-1"
          />
          <SegmentedControl
            size="xs"
            value={sortBy}
            options={[
              { value: 'downloads', label: t.sortDownloads },
              { value: 'updated', label: t.sortUpdated },
              { value: 'name', label: t.sortName },
            ]}
            onValueChange={setSortBy}
            className="shrink-0"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <TogglePill active={hideInstalled} onClick={() => setHideInstalled((v) => !v)}>
            <span>{t.hideInstalled}</span>
          </TogglePill>
          <TogglePill active={showUnsupported} onClick={() => setShowUnsupported((v) => !v)}>
            <span>{t.showUnsupported}</span>
          </TogglePill>
          <TogglePill active={groupByRepo} onClick={() => setGroupByRepo((v) => !v)}>
            <span>{t.groupByRepo}</span>
          </TogglePill>
          <Badge variant="outline" className="ml-auto font-mono text-[10px] tabular-nums">
            {filtered.length}
          </Badge>
        </div>
      </Surface>

      <Surface material="gaussian" blur={3.6} className="flex min-h-0 flex-1 flex-col overflow-hidden p-2">
        {failedRepos.length > 0 && (
          <div
            className={
              'mb-2 flex flex-wrap items-center justify-between gap-2 rounded-lg ' +
              'border border-amber-500/40 bg-amber-500/15 px-2.5 py-1.5 text-[11px] text-[color:var(--ui-text)]'
            }
          >
            <div className="flex min-w-0 flex-1 items-center gap-1.5">
              <AlertTriangle className="size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
              <Tooltip content={failedRepos.join('\n')} side="bottom" triggerClassName="min-w-0 flex-1">
                <span className="truncate">
                  {failedRepos.length} {t.failedRepos}: {failedRepos[0]}
                </span>
              </Tooltip>
            </div>
            <Button
              variant="secondary"
              size="xs"
              disabled={globalBusy}
              onClick={() => void invokeSafe('hub.plugins.retryFailedRepos')}
            >
              <RefreshCw className="size-3" />
              <span>{t.retry}</span>
            </Button>
          </div>
        )}
        <ScrollArea className="min-h-0 flex-1 space-y-2 pr-1">
          {!snapshot || (filtered.length === 0 && showLoading) ? (
            Array.from({ length: 5 }, (_, idx) => (
              <div
                key={idx}
                className={
                  'flex items-center justify-between gap-2 rounded-xl border ' +
                  'border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)] px-3 py-2'
                }
              >
                <div className="flex min-w-0 flex-1 items-center gap-2.5">
                  <Skeleton className="size-8 shrink-0 rounded-lg" />
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <Skeleton className="h-3.5 w-40" />
                    <Skeleton className="h-2.5 w-60 max-w-full" />
                  </div>
                </div>
                <Skeleton className="h-6 w-16 shrink-0 rounded-full" />
              </div>
            ))
          ) : filtered.length === 0 ? (
            <div className="flex h-36 items-center justify-center text-xs text-[color:var(--ui-text-muted)]">
              {t.empty}
            </div>
          ) : groupByRepo ? (
            groupedRepos.map((group) => {
              const collapsed = !hasSearch && Boolean(collapsedGroups[group.repoUrl]);
              const limit = groupLimits[group.repoUrl] ?? GROUP_PAGE_LIMIT;
              const groupItems = hasSearch ? group.items : group.items.slice(0, limit);
              return (
                <div
                  key={group.repoUrl || 'unknown'}
                  className={
                    'overflow-hidden rounded-xl border border-[color:var(--ui-border-subtle)] ' +
                    'bg-[color:var(--ui-surface-card)]'
                  }
                >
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
                      'bg-[color:var(--ui-surface-card-hover)]/45 px-3 py-2 text-left ' +
                      'transition-colors hover:bg-[color:var(--ui-surface-card-hover)]'
                    }
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2">
                      <ChevronDown
                        className={cn(
                          'size-3.5 shrink-0 text-[color:var(--ui-text-muted)] transition-transform duration-150',
                          collapsed && '-rotate-90',
                        )}
                      />
                      <span className="truncate font-mono text-[11px] font-semibold text-[color:var(--ui-text)]">
                        {group.repoUrl || t.unknownRepo}
                      </span>
                    </div>
                    <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                      {group.items.length}
                    </Badge>
                  </button>

                  {!collapsed && (
                    <div className="space-y-1.5 border-t border-[color:var(--ui-border-subtle)] p-2">
                      {groupItems.map((plugin) => {
                        const key = `${plugin.repoUrl}::${plugin.internalName}`;
                        const rowBusy = Boolean(
                          busyState?.busy &&
                            (busyState.target === null || busyState.target === plugin.internalName),
                        );
                        return (
                          <DiscoverPluginRow
                            key={key}
                            plugin={plugin}
                            t={t}
                            busy={rowBusy}
                            expanded={expandedKey === key}
                            onToggleExpand={() =>
                              setExpandedKey((cur) => (cur === key ? null : key))
                            }
                          />
                        );
                      })}
                      {!hasSearch && group.items.length > groupItems.length && (
                        <div className="flex justify-center pt-1">
                          <Button
                            variant="secondary"
                            size="xs"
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
            })
          ) : (
            <>
              {visible.map((plugin) => {
                const key = `${plugin.repoUrl}::${plugin.internalName}`;
                const rowBusy = Boolean(
                  busyState?.busy && (busyState.target === null || busyState.target === plugin.internalName),
                );
                return (
                  <DiscoverPluginRow
                    key={key}
                    plugin={plugin}
                    t={t}
                    busy={rowBusy}
                    expanded={expandedKey === key}
                    onToggleExpand={() => setExpandedKey((cur) => (cur === key ? null : key))}
                  />
                );
              })}
              {filtered.length > visible.length && (
                <div className="flex justify-center pt-1 pb-2">
                  <Button variant="secondary" size="xs" onClick={() => setPageSize((s) => s + PAGE_LIMIT)}>
                    +{Math.min(PAGE_LIMIT, filtered.length - visible.length)} ({filtered.length - visible.length})
                  </Button>
                </div>
              )}
            </>
          )}
        </ScrollArea>
      </Surface>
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
  return (
    <div
      className={cn(
        'rounded-xl border border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)] ' +
          'px-3 py-2 transition-colors hover:bg-[color:var(--ui-surface-card-hover)]',
        !plugin.isSupported && 'opacity-65',
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          type="button"
          data-dalamud-interactive=""
          onClick={onToggleExpand}
          className="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 text-left"
        >
          <PluginAvatar name={plugin.name} iconUrl={plugin.iconUrl} size={34} />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="truncate text-xs font-bold text-[color:var(--ui-text)]">{plugin.name}</span>
              <Badge variant="default" className="font-mono text-[9.5px]">
                v{plugin.version}
              </Badge>
              {plugin.isInstalled && (
                <Badge
                  variant="outline"
                  className={
                    'border-emerald-500/40 bg-emerald-500/15 font-medium ' +
                    'text-emerald-600 dark:text-emerald-400'
                  }
                >
                  <Check className="size-2.5" />
                  <span>{t.installedTag}</span>
                </Badge>
              )}
              {!plugin.isSupported && <Badge variant="destructive">{t.unsupportedTag}</Badge>}
              {plugin.downloadCount > 0 && (
                <span className="inline-flex items-center gap-1 text-[10px] text-[color:var(--ui-text-muted)]">
                  <span className="font-mono tabular-nums">{plugin.downloadCount.toLocaleString()}</span>
                  <span className="font-sans">{t.downloads}</span>
                </span>
              )}
            </div>
            <div className="truncate text-[11px] text-[color:var(--ui-text-muted)]">
              {plugin.punchline || plugin.internalName}
              {plugin.author ? ` · ${plugin.author}` : ''}
            </div>
          </div>
        </button>

        <div className="flex shrink-0 items-center gap-1.5">
          {!plugin.isInstalled && (
            <Button
              variant="pillBlue"
              size="xs"
              disabled={busy || !plugin.isSupported}
              onClick={() =>
                void invokeSafe('hub.plugins.install', {
                  internalName: plugin.internalName,
                  repoUrl: plugin.repoUrl,
                  useTesting: plugin.isTestingExclusive,
                })
              }
            >
              <Download className="size-3" />
              <span>{t.install}</span>
            </Button>
          )}
          {!plugin.isInstalled && plugin.canUseTesting && plugin.testingVersion && !plugin.isTestingExclusive && (
            <Tooltip content={t.installTesting} side="top">
              <Button
                variant="pill"
                size="xs"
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
                <Download className="size-3" />
                <span className="font-mono tabular-nums">v{plugin.testingVersion}</span>
              </Button>
            </Tooltip>
          )}
        </div>
      </div>

      {expanded && (
        <div
          className={
            'mt-2 space-y-2 border-t border-[color:var(--ui-border)] pt-2 ' +
            'text-[11px] text-[color:var(--ui-text-muted)]'
          }
        >
          {plugin.description && (
            <p className="leading-relaxed text-[color:var(--ui-text)]">{plugin.description}</p>
          )}
          <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-[color:var(--ui-text-muted)]">
            <span className="truncate font-mono">{plugin.repoUrl}</span>
            {plugin.projectUrl && /^https?:\/\//i.test(plugin.projectUrl) && (
              <Button
                variant="outline"
                size="xs"
                onClick={() => void invokeSafe('hub.action.openUrl', { url: plugin.projectUrl })}
              >
                <ExternalLink className="size-3" />
                <span>{t.repoPage}</span>
              </Button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
