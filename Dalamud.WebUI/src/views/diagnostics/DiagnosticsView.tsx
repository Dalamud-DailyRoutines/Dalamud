import { SPRING_SNAPPY, Surface, WindowShell, cn, syncDalamudRegions } from '@dalamud-dr/ui';
import { useDalamudChannel } from '@dalamud-dr/webview/react';
import { Activity, Anchor, Clock, Flame, Gauge, Layers } from 'lucide-react';
import { motion } from 'motion/react';
import { useEffect, useMemo, useState } from 'react';
import {
  SIDEBAR_BODY_GRID_CLASS,
  SIDEBAR_MAIN_CLASS,
  SIDEBAR_NAV_ACTIVE_PILL_CLASS,
  SIDEBAR_SURFACE_CLASS,
} from '@/components/SidebarNav';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import { decodeJsonStream } from '@/utils/stream';
import {
  type DiagnosticsSnapshot,
  type DiagnosticsTab,
  type HitchSettingsDto,
} from './DiagnosticsTypes';
import { HitchTab } from './HitchTab';
import { HooksTab } from './HooksTab';
import { ProfilerTab } from './ProfilerTab';
import { TimingStatsTab } from './TimingStatsTab';
import { WebViewTab } from './WebViewTab';

export function DiagnosticsView({
  messages,
  initialTab,
}: {
  messages: UIMessages;
  initialTab?: DiagnosticsTab;
}) {
  const nav = useDalamudChannel<{ tab: DiagnosticsTab }>('diag.nav');
  const snap = useDalamudChannel<DiagnosticsSnapshot>('diag.state', {
    transport: 'stream',
    decode: decodeJsonStream,
  });

  const [tab, setTab] = useState<DiagnosticsTab>(initialTab ?? 'draw');
  const [search, setSearch] = useState('');
  const [showDalamudHooks, setShowDalamudHooks] = useState(false);

  useEffect(() => {
    if (nav?.tab) setTab(nav.tab);
  }, [nav?.tab]);

  const selectTab = (next: DiagnosticsTab) => {
    setTab(next);
    setSearch('');
    void invokeSafe('diag.nav.set', { tab: next });
  };

  const t = messages.diagnostics;
  const q = search.trim().toLowerCase();

  const drawRows = useMemo(() => {
    const rows = [...(snap?.drawRows ?? [])];
    rows.sort((a, b) => b.averageMs - a.averageMs);
    if (!q) return rows;
    return rows.filter(
      (r) => r.pluginName.toLowerCase().includes(q) || r.internalName.toLowerCase().includes(q),
    );
  }, [snap?.drawRows, q]);

  const fwRows = useMemo(() => {
    const rows = [...(snap?.frameworkRows ?? [])];
    rows.sort((a, b) => b.averageMs - a.averageMs);
    if (!q) return rows;
    return rows.filter((r) => r.method.toLowerCase().includes(q));
  }, [snap?.frameworkRows, q]);

  const hookRows = useMemo(() => {
    const rows = snap?.hookRows ?? [];
    return rows.filter((r) => {
      if (!showDalamudHooks && r.isDalamud) return false;
      if (!q) return true;
      return r.detour.toLowerCase().includes(q) || r.assembly.toLowerCase().includes(q);
    });
  }, [snap?.hookRows, showDalamudHooks, q]);

  const navItems: readonly { id: DiagnosticsTab; label: string; icon: typeof Activity }[] = [
    { id: 'draw', label: t.tabs.draw, icon: Activity },
    { id: 'framework', label: t.tabs.framework, icon: Gauge },
    { id: 'hooks', label: t.tabs.hooks, icon: Anchor },
    { id: 'profiler', label: t.tabs.profiler, icon: Clock },
    { id: 'hitch', label: t.tabs.hitch, icon: Flame },
    { id: 'webview', label: t.tabs.webview, icon: Layers },
  ];

  const commitHitch = (patch: Partial<HitchSettingsDto>) => {
    const next: HitchSettingsDto = {
      uiBuilderHitch: snap?.hitch.uiBuilderHitch ?? 50,
      frameworkUpdateHitch: snap?.hitch.frameworkUpdateHitch ?? 50,
      gameNetworkUpHitch: snap?.hitch.gameNetworkUpHitch ?? 50,
      gameNetworkDownHitch: snap?.hitch.gameNetworkDownHitch ?? 50,
      ...patch,
    };
    void invokeSafe('diag.hitch.set', next);
  };

  return (
    <WindowShell
      title={t.title}
      gridCols={24}
      labels={messages.shell}
      bodyClassName={SIDEBAR_BODY_GRID_CLASS}
      footerMaterial="gaussian"
      footerLeft={
        snap ? (
          tab === 'webview' ? (
            <div className="flex min-w-0 items-center gap-1.5 text-xs leading-none text-[color:var(--ui-text-muted)]">
              <span className="inline-flex shrink-0 items-center gap-1">
                <span className="font-sans">{t.webview.activeSurfaces}</span>
                <span className="font-mono tabular-nums">{snap.webView.activeSurfaceCount}</span>
              </span>
              <span aria-hidden="true" className="shrink-0 opacity-50">
                ·
              </span>
              <span className="inline-flex shrink-0 items-center gap-1">
                <span className="font-sans">{t.webview.totalWindows}</span>
                <span className="font-mono tabular-nums">{snap.webView.windows.length}</span>
              </span>
            </div>
          ) : (
            <span className="font-mono text-[10.5px] tabular-nums text-[color:var(--ui-text-muted)]">
              {snap.hookRows.length} hooks · {snap.profilerEntries.length} spans
            </span>
          )
        ) : (
          ''
        )
      }
    >
      <Surface
        material="acrylic"
        blur={3.2}
        noise={0.1}
        className={SIDEBAR_SURFACE_CLASS}
      >
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              data-dalamud-interactive=""
              onClick={() => selectTab(item.id)}
              className={cn(
                'relative flex shrink-0 cursor-pointer items-center gap-2 rounded-xl',
                'px-2.5 py-2 text-left text-xs font-semibold transition-colors',
                'focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[color:var(--ui-accent)]',
                active
                  ? 'text-white'
                  : 'text-[color:var(--ui-text-muted)] hover:bg-[color:var(--ui-surface-card-hover)] ' +
                      'hover:text-[color:var(--ui-text)]',
              )}
            >
              {active && (
                <motion.span
                  layoutId="diag-nav-active-pill"
                  transition={SPRING_SNAPPY}
                  onAnimationComplete={syncDalamudRegions}
                  className={SIDEBAR_NAV_ACTIVE_PILL_CLASS}
                />
              )}
              <Icon className="relative z-10 size-3.5 shrink-0" />
              <span className="relative z-10 truncate">{item.label}</span>
            </button>
          );
        })}
      </Surface>

      <div className={SIDEBAR_MAIN_CLASS}>
        {tab === 'draw' && (
          <TimingStatsTab
            mode="draw"
            hasSnapshot={Boolean(snap)}
            t={t}
            enabled={snap?.drawStatsEnabled ?? false}
            totalLastMs={snap?.drawTotalLastMs ?? 0}
            totalAvgMs={snap?.drawTotalAvgMs ?? 0}
            collectiveAvgMs={snap?.drawCollectiveAvgMs ?? 0}
            drawRows={drawRows}
            frameworkRows={[]}
            search={search}
            onSearchChange={setSearch}
            onToggle={(checked) => void invokeSafe('diag.draw.toggle', { enabled: checked })}
            onReset={() => void invokeSafe('diag.draw.reset')}
          />
        )}

        {tab === 'framework' && (
          <TimingStatsTab
            mode="framework"
            hasSnapshot={Boolean(snap)}
            t={t}
            enabled={snap?.frameworkStatsEnabled ?? false}
            totalLastMs={snap?.frameworkTotalLastMs ?? 0}
            totalAvgMs={snap?.frameworkTotalAvgMs ?? 0}
            collectiveAvgMs={snap?.frameworkCollectiveAvgMs ?? 0}
            drawRows={[]}
            frameworkRows={fwRows}
            search={search}
            onSearchChange={setSearch}
            onToggle={(checked) => void invokeSafe('diag.framework.toggle', { enabled: checked })}
            onReset={() => void invokeSafe('diag.framework.reset')}
          />
        )}

        {tab === 'hooks' && (
          <HooksTab
            hasSnapshot={Boolean(snap)}
            t={t}
            hookRows={hookRows}
            showDalamudHooks={showDalamudHooks}
            search={search}
            onToggleDalamudHooks={setShowDalamudHooks}
            onSearchChange={setSearch}
          />
        )}

        {tab === 'profiler' && (
          <ProfilerTab
            hasSnapshot={Boolean(snap)}
            t={t}
            minTime={snap?.profilerMinTime ?? 0}
            maxTime={snap?.profilerMaxTime ?? 0}
            laneCount={snap?.profilerLaneCount ?? 0}
            entries={snap?.profilerEntries ?? []}
            events={snap?.profilerEvents ?? []}
          />
        )}

        {tab === 'hitch' && (
          <HitchTab
            hasSnapshot={Boolean(snap)}
            t={t}
            hitch={snap?.hitch}
            onCommitHitch={commitHitch}
          />
        )}

        {tab === 'webview' && (
          <WebViewTab
            hasSnapshot={Boolean(snap)}
            t={t}
            webView={snap?.webView}
            search={search}
            onSearchChange={setSearch}
            onRunGC={() => void invokeSafe('diag.webview.gc')}
            onReclaimWindow={(surfaceId) => void invokeSafe('diag.webview.reclaim', { surfaceId })}
          />
        )}
      </div>
    </WindowShell>
  );
}
