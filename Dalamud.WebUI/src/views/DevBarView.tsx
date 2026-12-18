import { Badge, Button, ScrollArea, Skeleton, Surface, Tooltip, cn, syncDalamudRegions } from '@dalamud-dr/ui';
import { useDalamudChannel } from '@dalamud-dr/webview/react';
import { ChevronDown, X } from 'lucide-react';
import { AnimatePresence } from 'motion/react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { MenuLayer } from '@/components/MenuLayer';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import { DevBarFrame, DevBarMenuContent } from './devbar/DevBarMenuContent';
import { DevBarSubmenu } from './devbar/DevBarSubmenu';
import { type DevBarState, type FlyoutPos, type MenuKey } from './devbar/DevBarTypes';
import { useSubmenuHoverIntent } from './devbar/useSubmenuHoverIntent';

export function DevBarView({ messages }: { messages: UIMessages }) {
  const state = useDalamudChannel<DevBarState>('devbar.state');
  const [openMenu, setOpenMenu] = useState<MenuKey | null>(null);
  const [subMenu, setSubMenu] = useState<'logLevel' | null>(null);
  const [subMenuPos, setSubMenuPos] = useState<FlyoutPos | null>(null);
  const [menuLeft, setMenuLeft] = useState(8);
  const dropdownRef = useRef<HTMLDivElement | null>(null);
  const logLevelBtnRef = useRef<HTMLButtonElement | null>(null);
  const btnRefs = useRef<Record<MenuKey, HTMLButtonElement | null>>({
    dalamud: null,
    draw: null,
    game: null,
    plugins: null,
    localization: null,
  });
  const t = messages.devbar;

  const updateMenuAnchor = useCallback((key: MenuKey | null) => {
    if (!key) return;
    const btn = btnRefs.current[key];
    if (!btn) return;
    const rect = btn.getBoundingClientRect();
    const maxLeft = Math.max(8, window.innerWidth - 260);
    setMenuLeft(Math.max(8, Math.min(maxLeft, Math.round(rect.left))));
  }, []);

  const measureLogLevelFlyout = useCallback((): FlyoutPos | null => {
    const dropEl = dropdownRef.current;
    const trigEl = logLevelBtnRef.current;
    if (!dropEl || !trigEl) return null;
    const dropRect = dropEl.getBoundingClientRect();
    const trigRect = trigEl.getBoundingClientRect();
    const flyoutW = 168;
    const flyoutH = 224;
    const flipLeft = dropRect.right + 6 + flyoutW > window.innerWidth - 8;
    const left = flipLeft
      ? Math.max(8, Math.round(dropRect.left - flyoutW - 6))
      : Math.round(dropRect.right + 6);
    const top = Math.max(
      40,
      Math.min(window.innerHeight - flyoutH - 8, Math.round(trigRect.top - 6)),
    );
    return { top, left, flipLeft, width: flyoutW, height: flyoutH };
  }, []);

  const closeSubMenuNow = useCallback(() => {
    setSubMenu(null);
  }, []);

  const { cancelClose: cancelSubMenuClose, scheduleClose: scheduleSubMenuClose } =
    useSubmenuHoverIntent(subMenu === 'logLevel', logLevelBtnRef, subMenuPos, closeSubMenuNow);

  const openLogLevelFlyout = useCallback(
    (toggleIfOpen = false) => {
      cancelSubMenuClose();
      if (toggleIfOpen && subMenu === 'logLevel') {
        setSubMenu(null);
        return;
      }
      const pos = measureLogLevelFlyout();
      if (pos) setSubMenuPos(pos);
      setSubMenu('logLevel');
    },
    [subMenu, measureLogLevelFlyout, cancelSubMenuClose],
  );

  useEffect(() => {
    updateMenuAnchor(openMenu);
    if (subMenu === 'logLevel') {
      const pos = measureLogLevelFlyout();
      if (pos) setSubMenuPos(pos);
    }
    syncDalamudRegions();
  }, [
    openMenu,
    subMenu,
    state?.showDevBarInfo,
    state?.gameUiHidden,
    updateMenuAnchor,
    measureLogLevelFlyout,
  ]);

  useEffect(() => {
    const onResize = () => {
      updateMenuAnchor(openMenu);
      if (subMenu === 'logLevel') {
        const pos = measureLogLevelFlyout();
        if (pos) setSubMenuPos(pos);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpenMenu(null);
        setSubMenu(null);
      }
    };
    const dismissAll = () => {
      setOpenMenu(null);
      setSubMenu(null);
    };

    window.addEventListener('resize', onResize);
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('mousedown', dismissAll);
    window.addEventListener('blur', dismissAll);
    return () => {
      window.removeEventListener('resize', onResize);
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('mousedown', dismissAll);
      window.removeEventListener('blur', dismissAll);
    };
  }, [openMenu, subMenu, updateMenuAnchor, measureLogLevelFlyout]);

  const toggleMenu = (key: MenuKey) => {
    setSubMenu(null);
    updateMenuAnchor(key);
    setOpenMenu((cur) => (cur === key ? null : key));
  };

  const runAction = (action: string) => {
    if (action === 'openNativeCrashMenu') void invokeSafe('devbar.openNativeCrashMenu');
    else void invokeSafe('devbar.action', { action });
    setOpenMenu(null);
    setSubMenu(null);
  };

  const menus: readonly { key: MenuKey; label: string }[] = [
    { key: 'dalamud', label: t.menus.dalamud },
    { key: 'draw', label: t.menus.draw },
    { key: 'game', label: t.menus.game },
    { key: 'plugins', label: t.menus.plugins },
    { key: 'localization', label: t.menus.localization },
  ];

  return (
    <div className="pointer-events-none relative flex h-full w-full flex-col overflow-hidden select-none text-xs">
      <Surface
        material="acrylic"
        blur={3.5}
        noise={0.04}
        blurRounding={0}
        data-dalamud-interactive=""
        className={cn(
          'pointer-events-auto flex h-8 w-full max-w-full shrink-0 items-center justify-between gap-2 overflow-hidden',
          'rounded-none border-x-0 border-t-0 border-b border-[color:var(--ui-border)]',
          'bg-[color:var(--ui-surface-popover)]/92 px-2.5 shadow-sm',
        )}
        onMouseDown={(e) => e.stopPropagation()}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex min-w-0 shrink items-center gap-0.5 overflow-x-auto [scrollbar-width:none]">
          {menus.map((item) => {
            const active = openMenu === item.key;
            return (
              <button
                key={item.key}
                ref={(el) => {
                  btnRefs.current[item.key] = el;
                }}
                type="button"
                data-dalamud-interactive=""
                onClick={() => toggleMenu(item.key)}
                className={cn(
                  'flex h-6 shrink-0 cursor-pointer items-center gap-1 rounded-md px-2 text-xs',
                  'font-medium leading-none transition-colors',
                  active
                    ? 'bg-[color:var(--ui-accent-soft)] text-[color:var(--ui-text)]'
                    : 'text-[color:var(--ui-text)]/88 hover:bg-[color:var(--ui-surface-card-hover)] ' +
                        'hover:text-[color:var(--ui-text)]',
                )}
              >
                <span>{item.label}</span>
                <ChevronDown className={cn('size-3 opacity-70 transition-transform', active && 'rotate-180')} />
              </button>
            );
          })}

          {state?.gameUiHidden && (
            <Badge variant="destructive" className="ml-1 shrink-0 text-xs">
              {t.status.uiHidden}
            </Badge>
          )}
          {state?.safeMode && (
            <Badge variant="destructive" className="ml-1 shrink-0 text-xs">
              {t.status.safeMode}
            </Badge>
          )}
        </div>

        <div className="flex min-w-24 flex-1 justify-end items-center gap-2 text-xs leading-none text-[color:var(--ui-text)]/88">
          {!state && <Skeleton className="h-3.5 w-36 rounded" />}
          {state?.showDevBarInfo && state.stats && (
            <div className="@container flex min-w-0 flex-1 items-center justify-end gap-2 overflow-hidden">
              <span className="hidden @min-[35rem]:inline truncate font-mono font-semibold text-[color:var(--ui-accent)]">
                {state.branch}
              </span>
              <span className="hidden @min-[45rem]:inline truncate font-mono text-[color:var(--ui-text-muted)]">
                {state.version}
              </span>
              <span className="hidden @min-[28rem]:inline font-mono tabular-nums text-[color:var(--ui-text-muted)]">
                <DevBarFrame />
              </span>
              <span className="shrink-0 font-mono font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
                {Math.round(state.stats.fps)} fps
              </span>
              <span className="hidden @min-[14rem]:inline-flex shrink-0 items-center gap-1">
                <span className="font-sans text-[color:var(--ui-text-muted)]">{t.status.memory}:</span>
                <span className="font-mono tabular-nums">{state.stats.managedMemoryText}</span>
              </span>
              <span className="hidden @min-[22rem]:inline-flex shrink-0 items-center gap-1">
                <span className="font-sans text-[color:var(--ui-text-muted)]">{t.status.vram}:</span>
                <span className="font-mono tabular-nums">{state.stats.videoMemoryText}</span>
              </span>
            </div>
          )}

          <Tooltip content={t.actions.hideBar} side="bottom">
            <Button
              variant="ghost"
              size="icon"
              aria-label={t.actions.hideBar}
              onClick={() => void invokeSafe('devbar.hide')}
              className="h-6 w-6 shrink-0 hover:bg-rose-500/20 hover:text-rose-600 dark:hover:text-rose-400"
            >
              <X className="size-3.5" />
            </Button>
          </Tooltip>
        </div>
      </Surface>

      <AnimatePresence onExitComplete={() => syncDalamudRegions()}>
        {openMenu && state && (
          <MenuLayer
            ref={dropdownRef}
            key={openMenu}
            initial={{ opacity: 0, y: -6, scaleY: 0.96 }}
            animate={{ opacity: 1, y: 0, scaleY: 1 }}
            exit={{ opacity: 0, y: -4, scaleY: 0.97 }}
            transition={{ duration: 0.12 }}
            onUpdate={() => syncDalamudRegions()}
            onAnimationComplete={() => syncDalamudRegions()}
            onMouseDown={(e) => e.stopPropagation()}
            onClick={(e) => e.stopPropagation()}
            style={{ left: menuLeft, transformOrigin: 'top left' }}
            className="pointer-events-none absolute top-9 z-20"
          >
            <Surface
              material="acrylic"
              blur={4.0}
              noise={0}
              blurRounding={12}
              data-dalamud-interactive=""
              className={cn(
                'pointer-events-auto flex max-h-[calc(100vh-52px)] min-w-56 max-w-80 flex-col',
                'overflow-hidden rounded-xl border border-[color:var(--ui-border)]',
                'bg-[color:var(--ui-surface-popover)] p-1.5 shadow-[0_14px_38px_rgba(0,0,0,0.45)]',
              )}
            >
              <ScrollArea
                className="flex max-h-[calc(100vh-64px)] flex-col gap-0.5"
                onScroll={() => {
                  if (subMenu === 'logLevel') {
                    const pos = measureLogLevelFlyout();
                    if (pos) setSubMenuPos(pos);
                  }
                }}
              >
                <DevBarMenuContent
                  openMenu={openMenu}
                  state={state}
                  t={t}
                  subMenuOpen={subMenu === 'logLevel'}
                  logLevelBtnRef={logLevelBtnRef}
                  onHideBar={() => void invokeSafe('devbar.hide')}
                  onRunAction={runAction}
                  onToggleSetting={(key) => void invokeSafe('devbar.toggleSetting', { key })}
                  onSetLanguage={(mode) => {
                    void invokeSafe('devbar.setLanguage', { mode });
                    setOpenMenu(null);
                  }}
                  onOpenLogLevel={openLogLevelFlyout}
                  onScheduleSubMenuClose={scheduleSubMenuClose}
                />
              </ScrollArea>
            </Surface>
          </MenuLayer>
        )}
      </AnimatePresence>

      <DevBarSubmenu
        visible={openMenu === 'dalamud' && subMenu === 'logLevel'}
        pos={subMenuPos}
        logLevels={state?.logLevels ?? []}
        activeLevel={state?.logLevel ?? ''}
        onMouseEnter={cancelSubMenuClose}
        onMouseLeave={scheduleSubMenuClose}
        onSelectLevel={(lvl) => {
          void invokeSafe('devbar.setLogLevel', { level: lvl });
          setSubMenu(null);
        }}
      />
    </div>
  );
}
