import { type ReactNode, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { prefetchIcon } from '@/components/pluginIcons';

// A viewport margin can be clipped by nested containers. Use the
// actual list as root so the lead distance applies inside that clip.
function createObserverPool(margin: number) {
  const observers = new WeakMap<Element, IntersectionObserver>();
  const listeners = new WeakMap<Element, (entry: IntersectionObserverEntry) => void>();
  return (node: Element, listener: (entry: IntersectionObserverEntry) => void) => {
    const root = node.closest('[data-hub-scroll]') ?? document.documentElement;
    let observer = observers.get(root);
    if (!observer) {
      observer = new IntersectionObserver((entries) => {
        for (const entry of entries) listeners.get(entry.target)?.(entry);
      }, { root, rootMargin: `${margin}px 0px` });
      observers.set(root, observer);
    }
    listeners.set(node, listener);
    observer.observe(node);
    return () => {
      observer.unobserve(node);
      listeners.delete(node);
    };
  };
}

const observeRow = createObserverPool(400);
const observeIcon = createObserverPool(1600);

interface PluginRowSlotProps {
  iconUrl: string | null;
  initial: boolean;
  expanded: boolean;
  estimatedHeight: number;
  children: ReactNode;
}

export function PluginRowSlot({
  iconUrl,
  initial,
  expanded,
  estimatedHeight,
  children,
}: PluginRowSlotProps) {
  const ref = useRef<HTMLDivElement>(null);
  const [placeholderHeight, setPlaceholderHeight] = useState(initial ? null : estimatedHeight);
  const [focused, setFocused] = useState(false);
  const mounted = placeholderHeight === null || focused || expanded;

  useEffect(() => {
    if (mounted || !iconUrl) return;
    const node = ref.current!;
    let cancel: (() => void) | undefined;
    const stop = observeIcon(node, ({ isIntersecting }) => {
      cancel?.();
      cancel = isIntersecting ? prefetchIcon(iconUrl) : undefined;
    });
    return () => {
      cancel?.();
      stop();
    };
  }, [mounted, iconUrl]);

  useLayoutEffect(() => {
    // Never recycle a focused row or use its expanded details as a collapsed placeholder.
    if (expanded || focused) return;
    const node = ref.current!;
    return observeRow(node, (entry) => {
      if (entry.isIntersecting) setPlaceholderHeight(null);
      else if (entry.boundingClientRect.height > 0) setPlaceholderHeight(entry.boundingClientRect.height);
    });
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
