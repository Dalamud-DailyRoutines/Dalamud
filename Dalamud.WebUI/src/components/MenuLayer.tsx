import { cn } from '@dalamud-dr/ui';
import { motion, useIsPresent } from 'motion/react';
import type { ComponentProps } from 'react';

// AnimatePresence keeps the old menu mounted while it fades. Preserve the
// host hit region until it disappears, but never dispatch its commands.
export function MenuLayer(props: ComponentProps<typeof motion.div>) {
  const present = useIsPresent();
  return <motion.div {...props} inert={!present} className={cn('webui-menu-layer', props.className)} />;
}
