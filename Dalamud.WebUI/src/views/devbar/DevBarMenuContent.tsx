import { Separator, cn } from '@dalamud-dr/ui';
import { Check, ChevronRight } from 'lucide-react';
import { useDalamudChannel, useDalamudWindowVisibility } from '@dalamud-dr/webview/react';
import { type Ref, useEffect, useState } from 'react';
import { invokeSafe } from '@/utils/bridge';
import { type UIMessages } from '@/i18n/messages';
import { type DevBarState, type MenuKey } from './DevBarTypes';

export function DevBarFrame() {
  const frame = useDalamudChannel<number>('devbar.frame', {
    transport: 'stream',
    decode: (view) => Number(view.getBigUint64(0, true)),
  });
  return <>#{frame === undefined ? '------' : String(frame).padStart(6, '0')}</>;
}

function LoadedPluginCount() {
  const [count, setCount] = useState<number>();
  const visible = useDalamudWindowVisibility();
  useEffect(() => {
    if (!visible) return;
    let active = true;
    let timer: number | undefined;
    const refresh = async () => {
      const result = await invokeSafe<{ count: number }>('devbar.loadedCount');
      if (!active) return;
      if (result) setCount(result.count);
      timer = window.setTimeout(refresh, 1000);
    };
    void refresh();
    return () => { active = false; window.clearTimeout(timer); };
  }, [visible]);
  return <>{count ?? '…'}</>;
}

interface DevBarMenuContentProps {
  openMenu: MenuKey;
  state: DevBarState;
  t: UIMessages['devbar'];
  subMenuOpen: boolean;
  logLevelBtnRef: Ref<HTMLButtonElement>;
  onHideBar: () => void;
  onRunAction: (action: string) => void;
  onToggleSetting: (key: string) => void;
  onSetLanguage: (mode: string) => void;
  onOpenLogLevel: (toggleIfOpen?: boolean) => void;
  onScheduleSubMenuClose: () => void;
}

export function DevBarMenuContent({
  openMenu,
  state,
  t,
  subMenuOpen,
  logLevelBtnRef,
  onHideBar,
  onRunAction,
  onToggleSetting,
  onSetLanguage,
  onOpenLogLevel,
  onScheduleSubMenuClose,
}: DevBarMenuContentProps) {
  if (openMenu === 'dalamud') {
    return (
      <>
        <MenuItem label={t.actions.hideBar} onMouseEnter={onScheduleSubMenuClose} onClick={onHideBar} />
        <MenuCheck
          label={t.actions.openAtStartup}
          checked={state.devBarOpenAtStartup}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onToggleSetting('devBarOpenAtStartup')}
        />
        <MenuDivider />
        <MenuItem
          label={t.actions.openLog}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('openLog')}
        />
        <MenuSubTrigger
          buttonRef={logLevelBtnRef}
          label={`${t.actions.logLevel}: ${state.logLevel}`}
          open={subMenuOpen}
          onClick={() => onOpenLogLevel(true)}
          onMouseEnter={() => onOpenLogLevel(false)}
          onMouseLeave={onScheduleSubMenuClose}
        />
        <MenuCheck
          label={t.actions.syncLog}
          checked={state.logSynchronously}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onToggleSetting('logSynchronously')}
        />
        <MenuDivider />
        <MenuItem
          label={t.actions.openData}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('openData')}
        />
        <MenuItem
          label={t.actions.openSettings}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('openSettings')}
        />
        <MenuItem
          label={t.actions.openComponentDemo}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('openComponentDemo')}
        />
        <MenuItem
          label={t.actions.openColorsDemo}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('openColorsDemo')}
        />
        <MenuItem
          label={t.actions.openSelfTest}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('openSelfTest')}
        />
        <MenuItem
          label={t.actions.openStyleEditor}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('openStyleEditor')}
        />
        <MenuItem
          label={t.actions.openProfiler}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('openProfiler')}
        />
        <MenuItem
          label={t.actions.openHitch}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('openHitch')}
        />
        <MenuDivider />
        <MenuItem
          label={t.actions.unloadDalamud}
          danger
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('unloadDalamud')}
        />
        <MenuItem
          label={t.actions.restartGame}
          danger
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('restartGame')}
        />
        <MenuItem
          label={t.actions.killGame}
          danger
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onRunAction('killGame')}
        />
        <MenuDivider />
        <MenuCheck
          label={t.actions.addonLifecycle}
          checked={state.addonLifecycleEnabled}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onToggleSetting('addonLifecycle')}
        />
        <MenuCheck
          label={t.actions.agentLifecycle}
          checked={state.agentLifecycleEnabled}
          onMouseEnter={onScheduleSubMenuClose}
          onClick={() => onToggleSetting('agentLifecycle')}
        />
        {state.canOpenCrashMenu && (
          <MenuItem
            label={t.actions.crashMenu}
            danger
            onMouseEnter={onScheduleSubMenuClose}
            onClick={() => onRunAction('openNativeCrashMenu')}
          />
        )}
        <MenuDivider />
        <div className="space-y-0.5 px-2.5 py-1.5 font-mono text-xs text-[color:var(--ui-text-muted)]">
          <div>Game: {state.gameVersion}</div>
          <div>Dalamud: {state.version}</div>
          <div className="truncate">{state.clientStructsVersion}</div>
          <div>.NET {state.runtimeVersion}</div>
        </div>
      </>
    );
  }

  if (openMenu === 'draw') {
    return (
      <>
        <MenuCheck
          label={t.actions.monospaceTest}
          checked={state.monospaceTestWindows}
          onClick={() => onToggleSetting('monospace')}
        />
        <MenuCheck
          label={t.actions.imguiDemo}
          checked={state.imguiDemoWindow}
          onClick={() => onToggleSetting('imguiDemo')}
        />
        <MenuCheck
          label={t.actions.implotDemo}
          checked={state.implotDemoWindow}
          onClick={() => onToggleSetting('implotDemo')}
        />
        <MenuCheck
          label={t.actions.imguiMetrics}
          checked={state.imguiMetricsWindow}
          onClick={() => onToggleSetting('imguiMetrics')}
        />
        <MenuDivider />
        <MenuItem label={t.actions.clearFocus} onClick={() => onRunAction('clearFocus')} />
        <MenuItem label={t.actions.exportStyle} onClick={() => onRunAction('exportStyle')} />
        <MenuCheck
          label={t.actions.showTelemetry}
          checked={state.showDevBarInfo}
          onClick={() => onToggleSetting('showDevBarInfo')}
        />
        {state.showDevBarInfo && state.stats && (
          <div className="space-y-1 break-words px-2.5 py-1.5 font-mono text-xs tabular-nums text-[color:var(--ui-text-muted)]">
            <div>{state.branch} · {state.version}</div>
            <div><DevBarFrame /> · {Math.round(state.stats.fps)} fps</div>
            <div>{t.status.memory} {state.stats.managedMemoryText}</div>
            <div>{t.status.vram} {state.stats.videoMemoryText}</div>
          </div>
        )}
      </>
    );
  }

  if (openMenu === 'game') {
    return (
      <>
        <MenuItem label={t.actions.exDefault} onClick={() => onRunAction('exceptionDefault')} />
        <MenuItem label={t.actions.exDebug} onClick={() => onRunAction('exceptionDebug')} />
        <MenuItem label={t.actions.exNone} onClick={() => onRunAction('exceptionNone')} />
      </>
    );
  }

  if (openMenu === 'plugins') {
    return (
      <>
        <MenuItem label={t.actions.openPlugins} onClick={() => onRunAction('openPlugins')} />
        <MenuItem label={t.actions.clearIconCache} onClick={() => onRunAction('clearIconCache')} />
        <MenuDivider />
        <MenuItem label={t.actions.openStats} onClick={() => onRunAction('openStats')} />
        <MenuItem label={t.actions.printPlugins} onClick={() => onRunAction('printPlugins')} />
        <MenuItem label={t.actions.scanDevPlugins} onClick={() => onRunAction('scanDevPlugins')} />
        <MenuDivider />
        <MenuCheck
          label={t.actions.loadBanned}
          checked={state.loadBannedPlugins}
          onClick={() => onToggleSetting('loadBannedPlugins')}
        />
        {state.safeMode && (
          <MenuItem
            label={t.actions.disableSafeMode}
            danger
            onClick={() => onToggleSetting('disableSafeMode')}
          />
        )}
        <MenuDivider />
        <div className="space-y-0.5 px-2.5 py-1.5 font-mono text-xs tabular-nums text-[color:var(--ui-text-muted)]">
          <div>
            {t.status.apiLevel}: {state.apiLevel}
          </div>
          <div>
            {t.status.loadedPlugins}: <LoadedPluginCount />
          </div>
        </div>
      </>
    );
  }

  return (
    <>
      <MenuItem label={t.actions.exportLoc} onClick={() => onRunAction('exportLocalization')} />
      <MenuDivider />
      <MenuItem label={t.actions.locFallback} onClick={() => onSetLanguage('fallback')} />
      <MenuItem label={t.actions.locUi} onClick={() => onSetLanguage('ui')} />
      <MenuDivider />
      {state.applicableLanguages.map((code) => (
        <MenuCheck
          key={code}
          label={code.toUpperCase()}
          checked={state.currentLanguage === code}
          onClick={() => onSetLanguage(code)}
        />
      ))}
    </>
  );
}

export function MenuItem({
  label,
  danger,
  onClick,
  onMouseEnter,
}: {
  label: string;
  danger?: boolean;
  onClick: () => void;
  onMouseEnter?: () => void;
}) {
  return (
    <button
      type="button"
      data-dalamud-interactive=""
      onClick={onClick}
      onMouseEnter={onMouseEnter}
      className={cn(
        'flex w-full cursor-pointer items-center justify-between rounded-md px-2.5 py-1.5',
        'text-left text-xs transition-colors focus-visible:outline-none',
        'focus-visible:ring-1 focus-visible:ring-[color:var(--ui-accent)]',
        danger
          ? 'text-rose-600 hover:bg-rose-500/20 dark:text-rose-400'
          : 'text-[color:var(--ui-text)] hover:bg-[color:var(--ui-surface-card-hover)]',
      )}
    >
      <span className="truncate">{label}</span>
    </button>
  );
}

export function MenuCheck({
  label,
  checked,
  onClick,
  onMouseEnter,
}: {
  label: string;
  checked: boolean;
  onClick: () => void;
  onMouseEnter?: () => void;
}) {
  return (
    <button
      type="button"
      data-dalamud-interactive=""
      onClick={onClick}
      onMouseEnter={onMouseEnter}
      className={cn(
        'flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-1.5',
        'text-left text-xs text-[color:var(--ui-text)] transition-colors',
        'hover:bg-[color:var(--ui-surface-card-hover)] focus-visible:outline-none',
        'focus-visible:ring-1 focus-visible:ring-[color:var(--ui-accent)]',
      )}
    >
      <span className="truncate">{label}</span>
      {checked && <Check className="size-3.5 shrink-0 text-[color:var(--ui-accent)]" />}
    </button>
  );
}

export function MenuSubTrigger({
  buttonRef,
  label,
  open,
  onClick,
  onMouseEnter,
  onMouseLeave,
}: {
  buttonRef?: Ref<HTMLButtonElement>;
  label: string;
  open: boolean;
  onClick: () => void;
  onMouseEnter?: () => void;
  onMouseLeave?: () => void;
}) {
  return (
    <button
      ref={buttonRef}
      type="button"
      data-dalamud-interactive=""
      onClick={onClick}
      onMouseEnter={onMouseEnter}
      onMouseLeave={onMouseLeave}
      className={cn(
        'flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-1.5',
        'text-left text-xs text-[color:var(--ui-text)] transition-colors',
        'hover:bg-[color:var(--ui-surface-card-hover)] focus-visible:outline-none',
        'focus-visible:ring-1 focus-visible:ring-[color:var(--ui-accent)]',
        open && 'bg-[color:var(--ui-accent-soft)]',
      )}
    >
      <span className="truncate">{label}</span>
      <ChevronRight className="size-3 shrink-0 opacity-80" />
    </button>
  );
}

export function MenuDivider() {
  return <Separator className="my-1 bg-[color:var(--ui-border-subtle)]" />;
}
