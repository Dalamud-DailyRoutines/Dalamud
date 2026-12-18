import { ScrollArea } from '@dalamud-dr/ui';
import { createContext, useContext, useLayoutEffect, useRef, type ReactNode } from 'react';

// WindowShell unmounts its contents when folded. Keep offsets in the owning
// Hub, keyed by page (never by arbitrary search terms).
export const HubScrollPositions = createContext<Map<string, number> | null>(null);

export function HubScrollArea({
  page,
  className,
  children,
}: {
  page: string;
  className: string;
  children: ReactNode;
}) {
  const positions = useContext(HubScrollPositions);
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (ref.current) ref.current.scrollTop = positions?.get(page) ?? 0;
  }, [page, positions]);

  return (
    <ScrollArea
      data-hub-scroll=""
      innerRef={ref}
      className={className}
      onScroll={(e) => positions?.set(page, e.currentTarget.scrollTop)}
    >
      {children}
    </ScrollArea>
  );
}
