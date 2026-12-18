import { Surface, cn, syncDalamudRegions } from '@dalamud-dr/ui';
import { AnimatePresence } from 'motion/react';
import { MenuLayer } from '@/components/MenuLayer';
import { MenuCheck } from './DevBarMenuContent';
import { type FlyoutPos } from './DevBarTypes';

interface DevBarSubmenuProps {
  visible: boolean;
  pos: FlyoutPos | null;
  logLevels: readonly string[];
  activeLevel: string;
  onMouseEnter: () => void;
  onMouseLeave: () => void;
  onSelectLevel: (level: string) => void;
}

export function DevBarSubmenu({
  visible,
  pos,
  logLevels,
  activeLevel,
  onMouseEnter,
  onMouseLeave,
  onSelectLevel,
}: DevBarSubmenuProps) {
  return (
    <AnimatePresence onExitComplete={() => syncDalamudRegions()}>
      {visible && pos && (
        <MenuLayer
          key="logLevel-flyout"
          initial={{ opacity: 0, x: pos.flipLeft ? 6 : -6 }}
          animate={{ opacity: 1, x: 0 }}
          exit={{ opacity: 0, x: pos.flipLeft ? 6 : -6 }}
          transition={{ duration: 0.12 }}
          onUpdate={() => syncDalamudRegions()}
          onAnimationComplete={() => syncDalamudRegions()}
          onMouseEnter={onMouseEnter}
          onMouseLeave={onMouseLeave}
          onMouseDown={(e) => e.stopPropagation()}
          onClick={(e) => e.stopPropagation()}
          style={{ top: pos.top, left: pos.left }}
          className="pointer-events-none fixed z-30"
        >
          {/* Interactive hover bridge across the menu gap for diagonal travel */}
          <div
            data-dalamud-interactive=""
            className={cn(
              'pointer-events-auto absolute inset-y-0 w-2.5',
              pos.flipLeft ? '-right-2.5' : '-left-2.5',
            )}
          />
          <Surface
            material="gaussian"
            blur={3.6}
            blurRounding={12}
            data-dalamud-interactive=""
            className={cn(
              'pointer-events-auto flex w-42 flex-col gap-0.5 rounded-xl border',
              'border-[color:var(--ui-border)] bg-[color:var(--ui-surface-popover)] p-1.5',
              'shadow-[0_14px_38px_rgba(0,0,0,0.45)]',
            )}
          >
            {logLevels.map((lvl) => (
              <MenuCheck
                key={lvl}
                label={lvl}
                checked={activeLevel === lvl}
                onClick={() => onSelectLevel(lvl)}
              />
            ))}
          </Surface>
        </MenuLayer>
      )}
    </AnimatePresence>
  );
}
