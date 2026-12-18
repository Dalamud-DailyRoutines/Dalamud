import { Badge, Button, Surface, WindowShell, cn } from '@dalamud-dr/ui';
import { useDalamudChannel } from '@dalamud-dr/webview/react';
import {
  AlertTriangle,
  Compass,
  History,
  Info,
  Layers,
  Package,
  RefreshCw,
  Settings,
  X,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { clearFailedAvatarCache, prefetchIcon } from '@/components/pluginIcons';
import {
  SIDEBAR_BODY_GRID_CLASS,
  SIDEBAR_MAIN_CLASS,
  SIDEBAR_NAV_ACTIVE_PILL_CLASS,
  SIDEBAR_SURFACE_CLASS,
} from '@/components/SidebarNav';
import { WindowResizeHandle } from '@/components/WindowResizeHandle';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import { decodeJsonStream } from '@/utils/stream';
import { AboutPane } from './AboutPane';
import { ChangelogsPane } from './ChangelogsPane';
import { DiscoverPluginsPane, useDiscoverOptions } from './DiscoverPluginsPane';
import { HubScrollPositions } from './HubScrollArea';
import { InstalledPluginsPane, compareInstalledPlugins, type InstalledFilterKind } from './InstalledPluginsPane';
import { ProfilesPane } from './ProfilesPane';
import { SettingsPane, isSettingsTab, type SettingsSubTab } from './SettingsPane';
import type {
  HubAboutSnapshot,
  HubBusyState,
  HubNavState,
  HubPluginsSnapshot,
  HubSection,
  HubSettingsSnapshot,
} from './types';

const isPluginList = (section: HubSection) => section === 'installed' || section === 'discover';

interface HubViewProps {
  messages: UIMessages;
  initialRouteSection?: HubSection;
}

export function HubView({ messages, initialRouteSection }: HubViewProps) {
  const nav = useDalamudChannel<HubNavState>('hub.nav');
  const plugins = useDalamudChannel<HubPluginsSnapshot>('hub.plugins', {
    transport: 'stream',
    decode: decodeJsonStream,
  });
  const settings = useDalamudChannel<HubSettingsSnapshot>('hub.settings');
  const about = useDalamudChannel<HubAboutSnapshot>('hub.about');
  const busy = useDalamudChannel<HubBusyState>('hub.busy');

  const [section, setSection] = useState<HubSection>(initialRouteSection ?? 'installed');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [filter, setFilter] = useState<InstalledFilterKind>('all');
  const [settingsTab, setSettingsTab] = useState<SettingsSubTab>('general');
  const [positions] = useState(() => new Map<string, number>());
  const discoverOptions = useDiscoverOptions();
  const [searchText, setSearchText] = useState('');

  useEffect(() => {
    if (!nav) return;
    setSection(nav.section);
    if (nav.section === 'settings' && isSettingsTab(nav.subTab)) setSettingsTab(nav.subTab);
    if (nav.section === 'installed' && (nav.subTab === 'updatable' || nav.subTab === 'all')) {
      setFilter(nav.subTab);
    }
    if (nav.searchText !== undefined) {
      setSearchText(nav.searchText);
    }
  }, [nav]);

  // Warm just the first screen of the other plugin tab once this one has painted.
  useEffect(() => {
    if (!plugins || !isPluginList(section) || searchText) return;
    let cancel: Array<(() => void) | undefined> = [];
    const timer = window.setTimeout(() => {
      const other = section === 'installed'
        ? plugins.available.filter((p) => p.isSupported).sort((a, b) => a.name.localeCompare(b.name))
        : [...plugins.installed].sort(compareInstalledPlugins);
      cancel = other.slice(0, 6).map((plugin) => prefetchIcon(plugin.iconUrl));
    }, 180);
    return () => {
      window.clearTimeout(timer);
      for (const release of cancel) release?.();
    };
  }, [plugins, section, searchText]);

  const selectSection = (next: HubSection) => {
    const keepSearch = next === section || (isPluginList(section) && isPluginList(next));
    const query = keepSearch ? searchText : '';
    setSection(next);
    setSearchText(query);
    void invokeSafe('hub.nav.set', { section: next, subTab: '', searchText: query });
  };

  const t = messages.hub;
  const updatableCount = plugins?.updatableCount ?? 0;
  const isBusy = busy?.busy ?? false;

  const navItems: readonly {
    id: HubSection;
    label: string;
    icon: typeof Package;
    badge?: number;
    accent?: boolean;
  }[] = [
    {
      id: 'installed',
      label: t.nav.installed,
      icon: Package,
      badge: updatableCount > 0 ? updatableCount : plugins?.installed.length,
      accent: updatableCount > 0,
    },
    {
      id: 'discover',
      label: t.nav.discover,
      icon: Compass,
      badge: plugins?.available.length,
    },
    {
      id: 'profiles',
      label: t.nav.profiles,
      icon: Layers,
      badge: settings?.plugins.profilesEnabled ? plugins?.profiles.length : undefined,
    },
    { id: 'changelogs', label: t.nav.changelogs, icon: History },
    { id: 'settings', label: t.nav.settings, icon: Settings },
    { id: 'about', label: t.nav.about, icon: Info },
  ];

  return (
    <WindowShell
      title={t.title}
      gridCols={24}
      labels={messages.shell}
      bodyClassName={SIDEBAR_BODY_GRID_CLASS}
      showFooter={false}
      headerActions={
        <div className="flex items-center gap-2" data-dalamud-no-drag="">
          <Button
            variant="secondary"
            size="sm"
            disabled={isBusy}
            onClick={() => {
              clearFailedAvatarCache();
              void invokeSafe('hub.plugins.refresh');
            }}
          >
            <RefreshCw className={cn('size-3.5', isBusy && 'animate-spin')} />
            <span className="hidden sm:inline">{t.refresh}</span>
          </Button>
        </div>
      }
    >
      <Surface
        material="acrylic"
        blur={4.0}
        noise={0.04}
        blurRounding={0}
        className={SIDEBAR_SURFACE_CLASS}
      >
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = section === item.id;
          return (
            <button
              key={item.id}
              type="button"
              data-dalamud-interactive=""
              title={item.label}
              aria-current={active ? 'page' : undefined}
              onClick={() => selectSection(item.id)}
              className={cn(
                'relative flex shrink-0 cursor-pointer items-center justify-between gap-2',
                'rounded-xl px-1.5 py-2.5 text-sm font-semibold active:bg-[color:var(--ui-accent-soft)] xl:px-3',
                active
                  ? 'text-white'
                  : 'text-[color:var(--ui-text-muted)] hover:bg-[color:var(--ui-surface-card-hover)] ' +
                      'hover:text-[color:var(--ui-text)]',
              )}
            >
              {active && <span className={SIDEBAR_NAV_ACTIVE_PILL_CLASS} />}
              <span className="relative z-10 flex items-center gap-2.5 truncate">
                <Icon className="hidden size-4 shrink-0 xl:block" />
                <span className="truncate">{item.label}</span>
              </span>
              {item.badge !== undefined && item.badge > 0 && (
                <Badge
                  variant={item.accent ? 'accent' : active ? 'default' : 'outline'}
                  className="relative z-10 shrink-0 px-2 py-0.5 font-mono text-xs tabular-nums"
                >
                  {item.badge}
                </Badge>
              )}
            </button>
          );
        })}
      </Surface>

      <Surface
        material="acrylic"
        blur={4.0}
        noise={0}
        blurRounding={0}
        className={cn(SIDEBAR_MAIN_CLASS, 'rounded-none border-0 bg-[color:var(--ui-surface-gaussian)]')}
      >
        {(plugins?.safeMode || busy?.error) && (
          <div className="flex shrink-0 flex-col gap-1.5 border-b border-[color:var(--ui-border-subtle)] px-4 py-2 text-xs">
            {plugins?.safeMode && (
              <div className="flex items-center gap-2 text-amber-600 dark:text-amber-400">
                <AlertTriangle className="size-3.5 shrink-0" />
                <span>{t.safeModeBanner}</span>
              </div>
            )}
            {busy?.error && (
              <div className="flex min-w-0 items-center justify-between gap-2 text-rose-600 dark:text-rose-400">
                <span className="truncate">{busy.error}</span>
                <button
                  type="button"
                  data-dalamud-interactive=""
                  onClick={() => void invokeSafe('hub.busy.clearError')}
                  className={
                    'flex size-5 shrink-0 cursor-pointer items-center justify-center rounded ' +
                    'hover:bg-[color:var(--ui-surface-card-hover)]'
                  }
                  aria-label={messages.error.dismiss}
                >
                  <X className="size-3.5" />
                </button>
              </div>
            )}
          </div>
        )}
        <HubScrollPositions.Provider value={positions}>
          {section === 'installed' && (
            <InstalledPluginsPane
              messages={messages}
              snapshot={plugins}
              expandedId={expandedId}
              setExpandedId={setExpandedId}
              filter={filter}
              setFilter={setFilter}
              searchText={searchText}
              onSearchChange={setSearchText}
              busyState={busy}
            />
          )}
          {section === 'discover' && (
            <DiscoverPluginsPane
              options={discoverOptions}
              messages={messages}
              snapshot={plugins}
              searchText={searchText}
              onSearchChange={setSearchText}
              busyState={busy}
            />
          )}
          {section === 'profiles' && (
            <ProfilesPane
              messages={messages}
              snapshotReady={Boolean(plugins && settings)}
              profilesEnabled={settings?.plugins.profilesEnabled ?? false}
              profiles={plugins?.profiles ?? []}
              installedPlugins={plugins?.installed ?? []}
              busyState={busy}
            />
          )}
          {section === 'changelogs' && (
            <ChangelogsPane messages={messages} snapshot={plugins} />
          )}
          {section === 'settings' && (
            <SettingsPane
              installed={plugins?.installed ?? []}
              messages={messages}
              settings={settings}
              subTab={settingsTab}
              setSubTab={setSettingsTab}
              searchText={searchText}
              onSearchChange={setSearchText}
            />
          )}
          {section === 'about' && <AboutPane messages={messages} about={about} />}
        </HubScrollPositions.Provider>
      </Surface>
      <WindowResizeHandle hint={messages.shell.resizeHint} />
    </WindowShell>
  );
}
