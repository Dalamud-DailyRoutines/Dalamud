import { type ReactNode, useLayoutEffect, useRef, useState } from 'react';

// Share one observer across the installed list and all repository groups. Extend the
// nested ScrollArea clip as well as the viewport so rows mount before scrolling into view.
const margins = { rootMargin: '400px 0px', scrollMargin: '400px 0px' };
const listeners = new WeakMap<Element, (entry: IntersectionObserverEntry) => void>();
const observer = new IntersectionObserver((entries) => {
  for (const entry of entries) listeners.get(entry.target)?.(entry);
}, margins);

interface PluginRowSlotProps {
  initial: boolean;
  expanded: boolean;
  estimatedHeight: number;
  children: ReactNode;
}

export function PluginRowSlot({ initial, expanded, estimatedHeight, children }: PluginRowSlotProps) {
  const ref = useRef<HTMLDivElement>(null);
  const [placeholderHeight, setPlaceholderHeight] = useState(initial ? null : estimatedHeight);
  const [focused, setFocused] = useState(false);
  const mounted = placeholderHeight === null || focused || expanded;

  useLayoutEffect(() => {
    // Never recycle a focused row or use its expanded details as a collapsed placeholder.
    if (expanded || focused) return;
    const node = ref.current!;
    listeners.set(node, (entry) => {
      if (entry.isIntersecting) setPlaceholderHeight(null);
      else if (entry.boundingClientRect.height > 0) setPlaceholderHeight(entry.boundingClientRect.height);
    });
    observer.observe(node);
    return () => {
      observer.unobserve(node);
      listeners.delete(node);
    };
  }, [expanded, focused]);

  return (
    <div
      ref={ref}
      style={mounted ? undefined : { height: placeholderHeight }}
      onFocus={() => setFocused(true)}
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget)) setFocused(false);
      }}
    >
      {mounted && children}
    </div>
  );
}
