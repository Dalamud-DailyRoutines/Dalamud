import { Badge, Button, SPRING_SNAPPY, Skeleton, Surface, WindowShell, cn, syncDalamudRegions } from '@dalamud-dr/ui';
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
import { motion } from 'motion/react';
import { useEffect, useState } from 'react';
import { clearFailedAvatarCache } from '@/components/PluginAvatar';
import { type UiMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import { decodeJsonStream } from '@/utils/stream';
import { AboutPane } from './AboutPane';
import { ChangelogsPane } from './ChangelogsPane';
import { DiscoverPluginsPane } from './DiscoverPluginsPane';
import { InstalledPluginsPane } from './InstalledPluginsPane';
import { ProfilesPane } from './ProfilesPane';
import { SettingsPane } from './SettingsPane';
import type {
  HubAboutSnapshot,
  HubBusyState,
  HubNavState,
  HubPluginsSnapshot,
  HubSection,
  HubSettingsSnapshot,
} from './types';

interface HubViewProps {
  messages: UiMessages;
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
  const [subTab, setSubTab] = useState('');
  const [searchText, setSearchText] = useState('');

  useEffect(() => {
    if (!nav) return;
    setSection(nav.section);
    setSubTab(nav.subTab);
    if (nav.searchText !== undefined) {
      setSearchText(nav.searchText);
    }
  }, [nav]);

  const selectSection = (next: HubSection) => {
    setSection(next);
    void invokeSafe('hub.nav.set', { section: next, subTab: '', searchText });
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
      bodyClassName="min-h-0 overflow-hidden grid-rows-[auto_minmax(0,1fr)] md:grid-rows-1"
      footerMaterial="gaussian"
      headerActions={
        <div className="flex items-center gap-1.5" data-dalamud-no-drag="">
          <Button
            variant="secondary"
            size="xs"
            disabled={isBusy}
            onClick={() => {
              clearFailedAvatarCache();
              void invokeSafe('hub.plugins.refresh');
            }}
          >
            <RefreshCw className={cn('size-3', isBusy && 'animate-spin')} />
            <span className="hidden sm:inline">{t.refresh}</span>
          </Button>
        </div>
      }
      footerLeft={
        <div className="flex min-w-0 items-center gap-2 text-[11px]">
          {plugins?.safeMode && (
            <Badge variant="destructive" className="shrink-0">
              <AlertTriangle className="size-3" />
              <span>{t.safeModeBanner}</span>
            </Badge>
          )}
          {busy?.error && (
            <div className="flex min-w-0 items-center gap-1.5 text-rose-600 dark:text-rose-400">
              <span className="truncate">{busy.error}</span>
              <button
                type="button"
                data-dalamud-interactive=""
                onClick={() => void invokeSafe('hub.busy.clearError')}
                className={
                  'flex size-4 shrink-0 cursor-pointer items-center justify-center rounded ' +
                  'hover:bg-[color:var(--ui-surface-card-hover)]'
                }
                aria-label={messages.error.dismiss}
              >
                <X className="size-3" />
              </button>
            </div>
          )}
          {!busy?.error && !about && <Skeleton className="h-3 w-52 rounded" />}
          {!busy?.error && about && (
            <div className="flex min-w-0 items-center gap-1.5 text-xs leading-none text-[color:var(--ui-text-muted)]">
              <span className="truncate font-mono tabular-nums">{about.dalamudVersion}</span>
              <span aria-hidden="true" className="shrink-0 opacity-50">
                ·
              </span>
              <span className="shrink-0 font-mono tabular-nums">API {about.apiLevel}</span>
              <span aria-hidden="true" className="shrink-0 opacity-50">
                ·
              </span>
              <span className="inline-flex shrink-0 items-center gap-1">
                <span className="font-sans">{t.loadedPluginsLabel}</span>
                <span className="font-mono tabular-nums">
                  {about.loadedPluginCount}/{about.installedPluginCount}
                </span>
              </span>
            </div>
          )}
        </div>
      }
      footerRight={
        about ? (
          <span className="font-mono text-[10.5px] text-[color:var(--ui-text-muted)]">
            {about.gameVersion}
          </span>
        ) : (
          <Skeleton className="h-3 w-16 rounded" />
        )
      }
    >
      <Surface
        material="acrylic"
        blur={3.2}
        noise={0.1}
        className={
          'col-span-24 flex shrink-0 flex-row gap-1 overflow-x-auto p-1.5 ' +
          'md:col-span-6 md:min-h-0 md:flex-col md:overflow-y-auto lg:col-span-5'
        }
      >
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = section === item.id;
          return (
            <button
              key={item.id}
              type="button"
              data-dalamud-interactive=""
              onClick={() => selectSection(item.id)}
              className={cn(
                'relative flex shrink-0 cursor-pointer items-center justify-between gap-2',
                'rounded-xl px-2.5 py-2 text-xs font-semibold transition-colors',
                active
                  ? 'text-white'
                  : 'text-[color:var(--ui-text-muted)] hover:bg-[color:var(--ui-surface-card-hover)] ' +
                      'hover:text-[color:var(--ui-text)]',
              )}
            >
              {active && (
                <motion.span
                  layoutId="hub-nav-active-pill"
                  transition={SPRING_SNAPPY}
                  onAnimationComplete={syncDalamudRegions}
                  className={
                    'pointer-events-none absolute inset-0 rounded-xl border border-white/35 bg-gradient-to-b ' +
                    'from-[color:color-mix(in_srgb,var(--ui-accent)_86%,white_22%)] to-[color:var(--ui-accent)] ' +
                    'shadow-[inset_0_1px_1px_rgba(255,255,255,0.55),0_2px_12px_var(--ui-accent-glow)]'
                  }
                />
              )}
              <span className="relative z-10 flex items-center gap-2 truncate">
                <Icon className="size-3.5 shrink-0" />
                <span className="truncate">{item.label}</span>
              </span>
              {item.badge !== undefined && item.badge > 0 && (
                <Badge
                  variant={item.accent ? 'accent' : active ? 'default' : 'outline'}
                  className="relative z-10 shrink-0 font-mono text-[9.5px]"
                >
                  {item.badge}
                </Badge>
              )}
            </button>
          );
        })}
      </Surface>

      <div className="col-span-24 flex min-h-0 flex-1 flex-col overflow-hidden md:col-span-18 lg:col-span-19">
        {section === 'installed' && (
          <InstalledPluginsPane
            messages={messages}
            snapshot={plugins}
            initialSubTab={subTab}
            searchText={searchText}
            onSearchChange={setSearchText}
            busyState={busy}
          />
        )}
        {section === 'discover' && (
          <DiscoverPluginsPane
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
            messages={messages}
            settings={settings}
            initialSubTab={subTab}
            searchText={searchText}
            onSearchChange={setSearchText}
          />
        )}
        {section === 'about' && <AboutPane messages={messages} about={about} />}
      </div>
    </WindowShell>
  );
}
