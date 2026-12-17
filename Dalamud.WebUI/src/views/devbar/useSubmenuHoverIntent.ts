import { useCallback, useEffect, useRef, type RefObject } from 'react';
import { type FlyoutPos } from './DevBarTypes';

interface Point {
  readonly x: number;
  readonly y: number;
}

function pointInTriangle(p: Point, a: Point, b: Point, c: Point): boolean {
  const area = (p1: Point, p2: Point, p3: Point) =>
    (p1.x - p3.x) * (p2.y - p3.y) - (p2.x - p3.x) * (p1.y - p3.y);
  const d1 = area(p, a, b);
  const d2 = area(p, b, c);
  const d3 = area(p, c, a);
  const hasNeg = d1 < 0 || d2 < 0 || d3 < 0;
  const hasPos = d1 > 0 || d2 > 0 || d3 > 0;
  return !(hasNeg && hasPos);
}

export function useSubmenuHoverIntent(
  isOpen: boolean,
  triggerRef: RefObject<HTMLButtonElement | null>,
  flyoutPos: FlyoutPos | null,
  onClose: () => void,
) {
  const closeTimerRef = useRef<number | null>(null);
  const leaveOriginRef = useRef<Point | null>(null);
  const lastCursorRef = useRef<Point | null>(null);

  const cancelClose = useCallback(() => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    leaveOriginRef.current = null;
  }, []);

  const resetTimer = useCallback(
    (delayMs: number) => {
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
      }
      closeTimerRef.current = window.setTimeout(() => {
        closeTimerRef.current = null;
        leaveOriginRef.current = null;
        onClose();
      }, delayMs);
    },
    [onClose],
  );

  const isInsideFlyout = useCallback(
    (pt: Point) =>
      flyoutPos !== null &&
      pt.x >= flyoutPos.left &&
      pt.x <= flyoutPos.left + flyoutPos.width &&
      pt.y >= flyoutPos.top &&
      pt.y <= flyoutPos.top + flyoutPos.height,
    [flyoutPos],
  );

  const isInAimTriangle = useCallback(
    (pt: Point, origin: Point) => {
      if (!flyoutPos) return false;
      const edgeX = flyoutPos.flipLeft ? flyoutPos.left + flyoutPos.width : flyoutPos.left;
      const cornerTop = { x: edgeX, y: flyoutPos.top - 12 };
      const cornerBottom = { x: edgeX, y: flyoutPos.top + flyoutPos.height + 12 };
      return pointInTriangle(pt, origin, cornerTop, cornerBottom);
    },
    [flyoutPos],
  );

  useEffect(() => {
    if (!isOpen) return;
    const onMove = (e: MouseEvent) => {
      const cur = { x: e.clientX, y: e.clientY };
      lastCursorRef.current = cur;
      const origin = leaveOriginRef.current;
      if (!origin) return;
      if (isInsideFlyout(cur)) {
        cancelClose();
        return;
      }
      if (isInAimTriangle(cur, origin)) {
        resetTimer(260);
        return;
      }
      cancelClose();
      onClose();
    };
    window.addEventListener('mousemove', onMove, { passive: true });
    return () => window.removeEventListener('mousemove', onMove);
  }, [isOpen, isInsideFlyout, isInAimTriangle, cancelClose, resetTimer, onClose]);

  useEffect(() => cancelClose, [cancelClose]);

  const scheduleClose = useCallback(() => {
    if (leaveOriginRef.current !== null) return;
    const trigRect = triggerRef.current?.getBoundingClientRect();
    const origin =
      lastCursorRef.current ??
      (trigRect
        ? {
            x: flyoutPos?.flipLeft ? trigRect.left : trigRect.right,
            y: trigRect.top + trigRect.height / 2,
          }
        : null);
    leaveOriginRef.current = origin;
    const inCone = origin !== null && isInAimTriangle(origin, origin);
    resetTimer(inCone ? 260 : 90);
  }, [triggerRef, flyoutPos, isInAimTriangle, resetTimer]);

  return { cancelClose, scheduleClose };
}
