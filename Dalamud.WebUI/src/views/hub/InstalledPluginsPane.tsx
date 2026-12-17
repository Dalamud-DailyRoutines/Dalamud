import {
  Badge,
  Button,
  Input,
  ScrollArea,
  SegmentedControl,
  Skeleton,
  Surface,
  Switch,
  TogglePill,
  Tooltip,
  cn,
} from '@dalamud-dr/ui';
import {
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
import { useEffect, useMemo, useState } from 'react';
import { PluginAvatar } from '@/components/PluginAvatar';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { HubBusyState, HubPluginsSnapshot, InstalledPluginDto } from './types';

export type InstalledFilterKind = 'all' | 'enabled' | 'disabled' | 'updatable' | 'dev' | 'favorites';

interface InstalledPluginsPaneProps {
  messages: UIMessages;
  snapshot: HubPluginsSnapshot | undefined;
  initialSubTab: string;
  searchText: string;
  onSearchChange: (text: string) => void;
  busyState: HubBusyState | undefined;
}

export function InstalledPluginsPane({
  messages,
  snapshot,
  initialSubTab,
  searchText,
  onSearchChange,
  busyState,
}: InstalledPluginsPaneProps) {
  const t = messages.hub.installed;
  const [filter, setFilter] = useState<InstalledFilterKind>(
    initialSubTab === 'updatable' ? 'updatable' : 'all',
  );
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [confirmUninstallId, setConfirmUninstallId] = useState<string | null>(null);

  useEffect(() => {
    setFilter(initialSubTab === 'updatable' ? 'updatable' : 'all');
  }, [initialSubTab]);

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
      .sort((a, b) => {
        if (a.isPinned !== b.isPinned) return a.isPinned ? -1 : 1;
        if (a.hasUpdate !== b.hasUpdate) return a.hasUpdate ? -1 : 1;
        return a.name.localeCompare(b.name);
      });
  }, [installed, filter, searchText]);

  const filterChips: readonly { id: InstalledFilterKind; label: string; badge?: number }[] = [
    { id: 'all', label: t.filterAll, badge: installed.length },
    { id: 'enabled', label: t.filterEnabled },
    { id: 'disabled', label: t.filterDisabled },
    { id: 'updatable', label: t.filterUpdates, badge: updatableCount },
    { id: 'dev', label: t.filterDev },
    { id: 'favorites', label: t.filterFavorites },
  ];

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2.5 overflow-hidden">
      <Surface material="acrylic" blur={3.2} noise={0.1} className="flex shrink-0 flex-col gap-2 p-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            value={searchText}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder={t.searchPlaceholder}
            className="min-w-32 flex-1"
          />
          {updatableCount > 0 && (
            <Button
              variant="pillActive"
              size="xs"
              disabled={globalBusy}
              onClick={() => void invokeSafe('hub.plugins.updateAll')}
            >
              <Download className="size-3" />
              <span className="tabular-nums">
                {t.updateAll} ({updatableCount})
              </span>
            </Button>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <SegmentedControl
            size="xs"
            value={filter}
            options={filterChips.map((chip) => ({
              value: chip.id,
              label: chip.label,
              badge: chip.badge !== undefined && chip.badge > 0 ? chip.badge : undefined,
            }))}
            onValueChange={setFilter}
            className="max-w-full flex-wrap"
          />
        </div>
      </Surface>

      <Surface material="gaussian" blur={3.6} className="flex min-h-0 flex-1 flex-col overflow-hidden p-2">
        <ScrollArea className="min-h-0 flex-1 space-y-1.5 pr-1">
          {!snapshot ? (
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
                    <Skeleton className="h-3.5 w-36" />
                    <Skeleton className="h-2.5 w-56 max-w-full" />
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Skeleton className="h-6 w-14 rounded-full" />
                  <Skeleton className="h-6 w-11 rounded-full" />
                </div>
              </div>
            ))
          ) : filtered.length === 0 ? (
            <div className="flex h-36 items-center justify-center text-xs text-[color:var(--ui-text-muted)]">
              {t.empty}
            </div>
          ) : (
            filtered.map((plugin) => {
              const rowBusy = Boolean(
                busyState?.busy && (busyState.target === null || busyState.target === plugin.workingId),
              );
              return (
                <InstalledPluginRow
                  key={plugin.workingId}
                  plugin={plugin}
                  t={t}
                  busy={rowBusy}
                  expanded={expandedId === plugin.workingId}
                  confirmingUninstall={confirmUninstallId === plugin.workingId}
                  onToggleExpand={() =>
                    setExpandedId((cur) => (cur === plugin.workingId ? null : plugin.workingId))
                  }
                  onArmUninstall={() =>
                    setConfirmUninstallId((cur) => (cur === plugin.workingId ? null : plugin.workingId))
                  }
                />
              );
            })
          )}
        </ScrollArea>
      </Surface>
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
  onArmUninstall: () => void;
}) {
  return (
    <div
      className={cn(
        'rounded-xl border border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)] ' +
          'px-3 py-2 transition-colors hover:bg-[color:var(--ui-surface-card-hover)]',
        plugin.isPinned && 'border-[color:var(--ui-accent)]/40 bg-[color:var(--ui-accent-soft)]',
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          type="button"
          data-dalamud-interactive=""
          onClick={onToggleExpand}
          className="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 text-left"
        >
          <PluginAvatar name={plugin.name} iconUrl={plugin.iconUrl} size={32} />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="truncate text-xs font-bold text-[color:var(--ui-text)]">{plugin.name}</span>
              <Badge variant="default" className="font-mono text-[9.5px]">
                v{plugin.version}
              </Badge>
              {plugin.isDev && <Badge variant="secondary">{t.devTag}</Badge>}
              {plugin.isTesting && <Badge variant="accent">{t.testing}</Badge>}
              {plugin.isOutdated && <Badge variant="destructive">{t.outdatedTag}</Badge>}
              {plugin.isBanned && <Badge variant="destructive">{t.bannedTag}</Badge>}
              {plugin.hasUpdate && plugin.updateVersion && (
                <Badge variant="accent">→ v{plugin.updateVersion}</Badge>
              )}
            </div>
            <div className="truncate text-[11px] text-[color:var(--ui-text-muted)]">
              {plugin.punchline || plugin.internalName}
              {plugin.author ? ` · ${plugin.author}` : ''}
            </div>
          </div>
        </button>

        <div className="flex shrink-0 items-center gap-1">
          {plugin.hasUpdate && (
            <Button
              variant="pillActive"
              size="xs"
              disabled={busy}
              onClick={() => void invokeSafe('hub.plugins.update', { workingId: plugin.workingId })}
            >
              <Download className="size-3" />
              <span className="hidden lg:inline">{t.update}</span>
            </Button>
          )}
          {plugin.hasMainUi && (
            <Button
              variant="secondary"
              size="xs"
              onClick={() =>
                void invokeSafe('hub.plugins.openUI', { workingId: plugin.workingId, config: false })
              }
            >
              <ExternalLink className="size-3" />
              <span className="hidden sm:inline">{t.openUI}</span>
            </Button>
          )}
          {plugin.hasConfigUi && (
            <Button
              variant="secondary"
              size="xs"
              onClick={() =>
                void invokeSafe('hub.plugins.openUI', { workingId: plugin.workingId, config: true })
              }
            >
              <Settings className="size-3" />
              <span className="hidden sm:inline">{t.openConfig}</span>
            </Button>
          )}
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
                plugin.isFavorite &&
                  'bg-amber-500/15 text-amber-600 hover:bg-amber-500/25 dark:text-amber-400',
              )}
            >
              <Star className="size-3" />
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
                plugin.isPinned &&
                  'bg-[color:var(--ui-accent-soft)] text-[color:var(--ui-accent)] ' +
                    'hover:bg-[color:var(--ui-accent-soft)]',
              )}
            >
              <Pin className="size-3" />
            </Button>
          </Tooltip>
          <Tooltip content={plugin.toggleBlockReason ?? undefined} side="left" disabled={!plugin.toggleBlockReason}>
            <div className="pl-1">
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
          {plugin.toggleBlockReason && (
            <p className="text-amber-600 dark:text-amber-400">{plugin.toggleBlockReason}</p>
          )}
          <div className="flex flex-wrap items-center gap-1.5">
            {plugin.isDev && (
              <Button
                variant="outline"
                size="xs"
                disabled={busy}
                onClick={() => void invokeSafe('hub.plugins.reload', { workingId: plugin.workingId })}
              >
                <RotateCw className="size-3" />
                <span>{t.reload}</span>
              </Button>
            )}
            <Button
              variant="outline"
              size="xs"
              onClick={() =>
                void invokeSafe('hub.plugins.openPath', {
                  workingId: plugin.workingId,
                  kind: 'pluginDir',
                })
              }
            >
              <FolderOpen className="size-3" />
              <span>{t.openDir}</span>
            </Button>
            {plugin.hasConfigFile && (
              <Button
                variant="outline"
                size="xs"
                onClick={() =>
                  void invokeSafe('hub.plugins.openPath', {
                    workingId: plugin.workingId,
                    kind: 'configFile',
                  })
                }
              >
                <FileCode2 className="size-3" />
                <span>{t.openConfigFile}</span>
              </Button>
            )}
            {plugin.canUseTesting && (
              <TogglePill
                active={plugin.hasTestingOptIn}
                onClick={() =>
                  void invokeSafe('hub.plugins.setFlag', {
                    workingId: plugin.workingId,
                    flag: 'testing',
                    value: !plugin.hasTestingOptIn,
                  })
                }
              >
                <FlaskConical className="size-3" />
                <span>{t.testing}</span>
              </TogglePill>
            )}
            <Button
              variant="outline"
              size="xs"
              disabled={busy}
              onClick={() => void invokeSafe('hub.plugins.resetConfig', { workingId: plugin.workingId })}
            >
              <RotateCcw className="size-3" />
              <span>{t.resetConfig}</span>
            </Button>
            {!plugin.isDev && (
              <Button
                variant={confirmingUninstall ? 'destructive' : 'outline'}
                size="xs"
                disabled={busy}
                onClick={() => {
                  if (!confirmingUninstall) {
                    onArmUninstall();
                    return;
                  }
                  void invokeSafe('hub.plugins.uninstall', {
                    workingId: plugin.workingId,
                    deleteConfig: false,
                  });
                }}
              >
                <Trash2 className="size-3" />
                <span>{confirmingUninstall ? t.confirmUninstall : t.uninstall}</span>
              </Button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
