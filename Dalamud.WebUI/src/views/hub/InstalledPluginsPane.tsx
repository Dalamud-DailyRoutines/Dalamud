import {
  Badge,
  Button,
  Input,
  SegmentedControl,
  Skeleton,
  Switch,
  TogglePill,
  Tooltip,
  cn,
} from '@dalamud-dr/ui';
import {
  ChevronDown,
  Download,
  ExternalLink,
  FileCode2,
  FlaskConical,
  FolderOpen,
  Pin,
  RotateCcw,
  RotateCw,
  Settings,
  Star,
  Trash2,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { PluginAvatar } from '@/components/PluginAvatar';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import { HubScrollArea } from './HubScrollArea';
import { PluginRowSlot } from './PluginRowSlot';
import type { HubBusyState, HubPluginsSnapshot, InstalledPluginDto } from './types';

export type InstalledFilterKind = 'all' | 'enabled' | 'disabled' | 'updatable' | 'dev' | 'favorites';

interface InstalledPluginsPaneProps {
  messages: UIMessages;
  snapshot: HubPluginsSnapshot | undefined;
  expandedId: string | null;
  setExpandedId: (id: string | null) => void;
  filter: InstalledFilterKind;
  setFilter: (filter: InstalledFilterKind) => void;
  searchText: string;
  onSearchChange: (text: string) => void;
  busyState: HubBusyState | undefined;
}

export function compareInstalledPlugins(a: InstalledPluginDto, b: InstalledPluginDto) {
  if (a.isPinned !== b.isPinned) return a.isPinned ? -1 : 1;
  if (a.hasUpdate !== b.hasUpdate) return a.hasUpdate ? -1 : 1;
  return a.name.localeCompare(b.name);
}

export function InstalledPluginsPane({
  messages,
  snapshot,
  expandedId,
  setExpandedId,
  filter,
  setFilter,
  searchText,
  onSearchChange,
  busyState,
}: InstalledPluginsPaneProps) {
  const t = messages.hub.installed;
  const [confirmUninstallId, setConfirmUninstallId] = useState<string | null>(null);

  const installed = snapshot?.installed ?? [];
  const updatableCount = snapshot?.updatableCount ?? 0;
  const globalBusy = Boolean(busyState?.busy && busyState.target === null);

  const filtered = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return installed
      .filter((p) => {
        if (filter === 'enabled' && !p.isLoaded) return false;
        if (filter === 'disabled' && p.isLoaded) return false;
        if (filter === 'updatable' && !p.hasUpdate) return false;
        if (filter === 'dev' && !p.isDev) return false;
        if (filter === 'favorites' && !p.isFavorite) return false;
        if (!q) return true;
        return (
          p.name.toLowerCase().includes(q) ||
          p.internalName.toLowerCase().includes(q) ||
          (p.author?.toLowerCase().includes(q) ?? false) ||
          (p.punchline?.toLowerCase().includes(q) ?? false) ||
          p.tags.some((tag) => tag.toLowerCase().includes(q))
        );
      })
      .sort(compareInstalledPlugins);
  }, [installed, filter, searchText]);

  const counts = useMemo(() => {
    let enabled = 0;
    let disabled = 0;
    let dev = 0;
    let favorites = 0;
    for (const p of installed) {
      if (p.isLoaded) enabled++;
      else disabled++;
      if (p.isDev) dev++;
      if (p.isFavorite) favorites++;
    }
    return { enabled, disabled, dev, favorites };
  }, [installed]);

  const filterChips: readonly { id: InstalledFilterKind; label: string; badge?: number }[] = [
    { id: 'all', label: t.filterAll, badge: installed.length },
    { id: 'enabled', label: t.filterEnabled, badge: counts.enabled },
    { id: 'disabled', label: t.filterDisabled, badge: counts.disabled },
    { id: 'updatable', label: t.filterUpdates, badge: updatableCount },
    { id: 'dev', label: t.filterDev, badge: counts.dev },
    { id: 'favorites', label: t.filterFavorites, badge: counts.favorites },
  ];

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div className="flex shrink-0 flex-col gap-2.5 border-b border-[color:var(--ui-border-subtle)] px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            value={searchText}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder={t.searchPlaceholder}
            className="h-9 min-w-36 flex-1 text-sm"
          />
          {updatableCount > 0 && (
            <Button
              variant="pillActive"
              size="sm"
              disabled={globalBusy}
              onClick={() => void invokeSafe('hub.plugins.updateAll')}
            >
              <Download className="size-3.5" />
              <span className="tabular-nums">
                {t.updateAll} ({updatableCount})
              </span>
            </Button>
          )}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <SegmentedControl
            size="sm"
            value={filter}
            options={filterChips.map((chip) => ({
              value: chip.id,
              label: chip.label,
              badge: chip.badge !== undefined && chip.badge > 0 ? chip.badge : undefined,
            }))}
            onValueChange={setFilter}
            className="max-w-full flex-wrap"
          />
          <span className="text-xs tabular-nums text-[color:var(--ui-text-muted)]">
            {t.countSummary.replace('{count}', String(filtered.length))}
          </span>
        </div>
      </div>

      <HubScrollArea page={`installed/${filter}`} className="min-h-0 flex-1">
        {!snapshot ? (
          <div className="divide-y divide-[color:var(--ui-border-subtle)]">
            {Array.from({ length: 5 }, (_, idx) => (
              <div key={idx} className="flex items-center justify-between gap-4 px-4 py-3.5">
                <div className="flex min-w-0 flex-1 items-center gap-3.5">
                  <Skeleton className="size-14 shrink-0 rounded-lg" />
                  <div className="min-w-0 flex-1 space-y-2">
                    <Skeleton className="h-4 w-40" />
                    <Skeleton className="h-3.5 w-72 max-w-full" />
                    <Skeleton className="h-3 w-36" />
                  </div>
                </div>
                <Skeleton className="h-6 w-11 shrink-0 rounded-full" />
              </div>
            ))}
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex h-44 items-center justify-center text-sm text-[color:var(--ui-text-muted)]">
            {t.empty}
          </div>
        ) : (
          <div className="divide-y divide-[color:var(--ui-border-subtle)]">
            {filtered.map((plugin, index) => {
              const rowBusy = Boolean(
                busyState?.busy && (busyState.target === null || busyState.target === plugin.workingId),
              );
              return (
                <PluginRowSlot
                  iconUrl={plugin.iconUrl}
                  key={plugin.workingId}
                  initial={index < 8}
                  expanded={expandedId === plugin.workingId}
                  estimatedHeight={plugin.hasUpdate || plugin.hasMainUi || plugin.hasConfigUi ? 128 : 92}
                >
                  <InstalledPluginRow
                    plugin={plugin}
                    t={t}
                    busy={rowBusy}
                    expanded={expandedId === plugin.workingId}
                    confirmingUninstall={confirmUninstallId === plugin.workingId}
                    onToggleExpand={() => {
                      setConfirmUninstallId(null);
                      setExpandedId(expandedId === plugin.workingId ? null : plugin.workingId);
                    }}
                    onArmUninstall={(armed) => setConfirmUninstallId(armed ? plugin.workingId : null)}
                  />
                </PluginRowSlot>
              );
            })}
          </div>
        )}
      </HubScrollArea>
    </div>
  );
}

function InstalledPluginRow({
  plugin,
  t,
  busy,
  expanded,
  confirmingUninstall,
  onToggleExpand,
  onArmUninstall,
}: {
  plugin: InstalledPluginDto;
  t: UIMessages['hub']['installed'];
  busy: boolean;
  expanded: boolean;
  confirmingUninstall: boolean;
  onToggleExpand: () => void;
  onArmUninstall: (armed: boolean) => void;
}) {
  const mustDisable = plugin.isDev && plugin.isLoaded;
  const uninstallLabel = plugin.isDev ? t.deleteDevDll : t.uninstall;
  const confirmLabel = plugin.isDev ? t.confirmDeleteDevDll : t.confirmUninstall;
  const hasQuickActions = plugin.hasUpdate || plugin.hasMainUi || plugin.hasConfigUi;

  return (
    <div
      className={cn(
        'px-4 py-3.5 transition-colors hover:bg-[color:var(--ui-surface-card-hover)]',
        plugin.isPinned && 'bg-[color:var(--ui-accent-soft)]/45',
        !plugin.isLoaded && !plugin.isPinned && 'opacity-78',
      )}
    >
      <div className="flex items-start gap-3.5">
        <PluginAvatar name={plugin.name} iconUrl={plugin.iconUrl} size={56} className="mt-0.5" />

        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-3">
            <button
              type="button"
              data-dalamud-interactive=""
              onClick={onToggleExpand}
              className="flex min-w-0 flex-1 cursor-pointer flex-wrap items-baseline gap-x-2.5 gap-y-0.5 text-left"
            >
              <span className="text-lg font-bold leading-tight text-[color:var(--ui-text)]">
                {plugin.name}
              </span>
              <span className="font-mono text-xs font-normal text-[color:var(--ui-text-muted)]">
                v{plugin.version}
              </span>
              {plugin.hasUpdate && plugin.updateVersion && (
                <span className="font-mono text-xs font-semibold text-[color:var(--ui-accent)]">
                  → v{plugin.updateVersion}
                </span>
              )}
              {plugin.isDev && (
                <Badge variant="secondary" className="text-[11px]">
                  {t.devTag}
                </Badge>
              )}
              {plugin.isTesting && (
                <Badge variant="accent" className="text-[11px]">
                  {t.testing}
                </Badge>
              )}
              {plugin.isOutdated && (
                <Badge variant="destructive" className="text-[11px]">
                  {t.outdatedTag}
                </Badge>
              )}
              {plugin.isBanned && (
                <Badge variant="destructive" className="text-[11px]">
                  {t.bannedTag}
                </Badge>
              )}
            </button>

            <div className="flex shrink-0 items-center gap-1">
              <Tooltip content={t.favorite} side="top">
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label={t.favorite}
                  onClick={() =>
                    void invokeSafe('hub.plugins.setFlag', {
                      workingId: plugin.workingId,
                      flag: 'favorite',
                      value: !plugin.isFavorite,
                    })
                  }
                  className={cn(
                    'h-7 w-7',
                    plugin.isFavorite &&
                      'bg-amber-500/15 text-amber-600 hover:bg-amber-500/25 dark:text-amber-400',
                  )}
                >
                  <Star className="size-3.5" />
                </Button>
              </Tooltip>
              <Tooltip content={t.pinned} side="top">
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label={t.pinned}
                  onClick={() =>
                    void invokeSafe('hub.plugins.setFlag', {
                      workingId: plugin.workingId,
                      flag: 'pinned',
                      value: !plugin.isPinned,
                    })
                  }
                  className={cn(
                    'h-7 w-7',
                    plugin.isPinned &&
                      'bg-[color:var(--ui-accent-soft)] text-[color:var(--ui-accent)] ' +
                        'hover:bg-[color:var(--ui-accent-soft)]',
                  )}
                >
                  <Pin className="size-3.5" />
                </Button>
              </Tooltip>
              <Tooltip content={plugin.toggleBlockReason ?? undefined} side="left" disabled={!plugin.toggleBlockReason}>
                <div className="px-1">
                  <Switch
                    checked={plugin.isLoaded}
                    disabled={busy || !plugin.canToggle}
                    aria-label={
                      plugin.isLoaded ? `${t.disableAria} ${plugin.name}` : `${t.enableAria} ${plugin.name}`
                    }
                    onCheckedChange={(checked) =>
                      void invokeSafe('hub.plugins.toggle', {
                        workingId: plugin.workingId,
                        enable: checked,
                      })
                    }
                  />
                </div>
              </Tooltip>
              <Button
                variant="ghost"
                size="icon"
                aria-label={expanded ? '收起详情' : '展开详情'}
                onClick={onToggleExpand}
                className="h-7 w-7 text-[color:var(--ui-text-muted)]"
              >
                <ChevronDown
                  className={cn('size-4 transition-transform duration-150', expanded && 'rotate-180')}
                />
              </Button>
            </div>
          </div>

          <p
            onClick={onToggleExpand}
            className="mt-1 cursor-pointer text-sm leading-snug text-[color:var(--ui-text)]/90"
          >
            {plugin.punchline || plugin.internalName}
          </p>

          <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-[color:var(--ui-text-muted)]">
              {plugin.author && (
                <span className="font-medium text-[color:var(--ui-text)]/75">{plugin.author}</span>
              )}
              {plugin.toggleBlockReason && (
                <span className="text-amber-600 dark:text-amber-400">{plugin.toggleBlockReason}</span>
              )}
            </div>

            {hasQuickActions && (
              <div className="flex shrink-0 flex-wrap items-center gap-2">
                {plugin.hasUpdate && (
                  <Button
                    variant="pillActive"
                    size="sm"
                    disabled={busy}
                    onClick={() => void invokeSafe('hub.plugins.update', { workingId: plugin.workingId })}
                  >
                    <Download className="size-4" />
                    <span>{t.update}</span>
                  </Button>
                )}
                {plugin.hasMainUi && (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() =>
                      void invokeSafe('hub.plugins.openUI', { workingId: plugin.workingId, config: false })
                    }
                  >
                    <ExternalLink className="size-4" />
                    <span>{t.openUI}</span>
                  </Button>
                )}
                {plugin.hasConfigUi && (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() =>
                      void invokeSafe('hub.plugins.openUI', { workingId: plugin.workingId, config: true })
                    }
                  >
                    <Settings className="size-4" />
                    <span>{t.openConfig}</span>
                  </Button>
                )}
              </div>
            )}
          </div>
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
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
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
          <div className="flex flex-wrap items-center gap-2 pt-0.5">
            {plugin.isDev && (
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => void invokeSafe('hub.plugins.reload', { workingId: plugin.workingId })}
              >
                <RotateCw className="size-3.5" />
                <span>{t.reload}</span>
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                void invokeSafe('hub.plugins.openPath', {
                  workingId: plugin.workingId,
                  kind: 'pluginDir',
                })
              }
            >
              <FolderOpen className="size-3.5" />
              <span>{t.openDir}</span>
            </Button>
            {plugin.hasConfigFile && (
              <Button
                variant="outline"
                size="sm"
                onClick={() =>
                  void invokeSafe('hub.plugins.openPath', {
                    workingId: plugin.workingId,
                    kind: 'configFile',
                  })
                }
              >
                <FileCode2 className="size-3.5" />
                <span>{t.openConfigFile}</span>
              </Button>
            )}
            {plugin.canUseTesting && (
              <TogglePill
                size="sm"
                active={plugin.hasTestingOptIn}
                onClick={() =>
                  void invokeSafe('hub.plugins.setFlag', {
                    workingId: plugin.workingId,
                    flag: 'testing',
                    value: !plugin.hasTestingOptIn,
                  })
                }
              >
                <FlaskConical className="size-3.5" />
                <span>{t.testing}</span>
              </TogglePill>
            )}
            <Button
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => void invokeSafe('hub.plugins.resetConfig', { workingId: plugin.workingId })}
            >
              <RotateCcw className="size-3.5" />
              <span>{t.resetConfig}</span>
            </Button>
            <Button
              variant={confirmingUninstall ? 'destructive' : 'outline'}
              size="sm"
              disabled={busy || mustDisable}
              onBlur={() => onArmUninstall(false)}
              onClick={() => {
                onArmUninstall(!confirmingUninstall);
                if (!confirmingUninstall) return;

                void invokeSafe('hub.plugins.uninstall', {
                  workingId: plugin.workingId,
                  deleteConfig: false,
                  deleteDevDll: plugin.isDev,
                });
              }}
            >
              <Trash2 className="size-3.5" />
              <span>{mustDisable ? t.disableBeforeDeleteDevDll : confirmingUninstall ? confirmLabel : uninstallLabel}</span>
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
