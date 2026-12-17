import { Button, Slider, Tooltip, cn } from '@dalamud-dr/ui';
import { RotateCcw } from 'lucide-react';
import { type KeyboardEvent, useEffect, useRef, useState } from 'react';

export interface NumericSliderProps {
  value: number;
  min: number;
  max: number;
  step?: number;
  inputStep?: number;
  decimals?: number;
  unit?: string;
  ariaLabel: string;
  disabled?: boolean;
  defaultValue?: number;
  resetLabel?: string;
  inputWidthClass?: string;
  className?: string;
  onValueChange: (value: number) => void;
  onValueCommit: (value: number) => void;
}

function clampValue(val: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, val));
}

function roundToDecimals(val: number, decimals: number): number {
  if (decimals <= 0) return Math.round(val);
  const factor = 10 ** decimals;
  return Math.round(val * factor) / factor;
}

function formatNumber(val: number, decimals: number): string {
  if (decimals <= 0) return String(Math.round(val));
  return val.toFixed(decimals);
}

export function NumericSlider({
  value,
  min,
  max,
  step = 1,
  inputStep,
  decimals = 0,
  unit,
  ariaLabel,
  disabled = false,
  defaultValue,
  resetLabel,
  inputWidthClass = 'w-24',
  className,
  onValueChange,
  onValueCommit,
}: NumericSliderProps) {
  const [focused, setFocused] = useState(false);
  const [draft, setDraft] = useState(() => formatNumber(value, decimals));
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!focused) {
      setDraft(formatNumber(value, decimals));
    }
  }, [value, decimals, focused]);

  const effectiveInputStep = inputStep ?? step;
  const sliderFactor = decimals > 0 ? 10 ** decimals : 1;
  const sliderMin = Math.round(min * sliderFactor);
  const sliderMax = Math.round(max * sliderFactor);
  const sliderStep = Math.max(1, Math.round(step * sliderFactor));
  const sliderVal = Math.round(clampValue(value, min, max) * sliderFactor);

  const commitParsed = (rawText: string) => {
    const cleaned = rawText.trim().replace(/,/g, '');
    const parsed = Number(cleaned);
    if (!cleaned || !Number.isFinite(parsed)) {
      setDraft(formatNumber(value, decimals));
      return;
    }
    const next = roundToDecimals(clampValue(parsed, min, max), decimals);
    setDraft(formatNumber(next, decimals));
    onValueChange(next);
    onValueCommit(next);
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      commitParsed(draft);
      inputRef.current?.blur();
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      setDraft(formatNumber(value, decimals));
      inputRef.current?.blur();
      return;
    }
    if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      e.preventDefault();
      const delta = (e.key === 'ArrowUp' ? 1 : -1) * effectiveInputStep * (e.shiftKey ? 10 : 1);
      const base = Number.isFinite(Number(draft)) ? Number(draft) : value;
      const next = roundToDecimals(clampValue(base + delta, min, max), decimals);
      setDraft(formatNumber(next, decimals));
      onValueChange(next);
      onValueCommit(next);
    }
  };

  const canReset =
    defaultValue !== undefined &&
    Math.abs(value - defaultValue) > (decimals > 0 ? 10 ** -decimals / 2 : 0.5);

  return (
    <div className={cn('flex min-w-0 flex-1 items-center gap-2.5', className)}>
      <Slider
        min={sliderMin}
        max={sliderMax}
        step={sliderStep}
        value={sliderVal}
        disabled={disabled}
        aria-label={ariaLabel}
        onValueChange={(raw) => {
          const next = roundToDecimals(raw / sliderFactor, decimals);
          setDraft(formatNumber(next, decimals));
          onValueChange(next);
        }}
        onValueCommit={(raw) => {
          const next = roundToDecimals(raw / sliderFactor, decimals);
          setDraft(formatNumber(next, decimals));
          onValueCommit(next);
        }}
      />

      <div
        className={cn(
          'flex h-8 shrink-0 items-center rounded-lg border border-[color:var(--ui-border)]',
          'bg-[color:var(--ui-surface-input)] px-2 shadow-[inset_0_1px_2px_rgba(0,0,0,0.22)]',
          'transition-colors focus-within:border-[color:var(--ui-accent)]',
          'focus-within:ring-1 focus-within:ring-[color:var(--ui-accent)]/60',
          disabled && 'pointer-events-none opacity-45',
          inputWidthClass,
        )}
      >
        <input
          ref={inputRef}
          type="text"
          inputMode={decimals > 0 ? 'decimal' : 'numeric'}
          data-dalamud-interactive=""
          aria-label={ariaLabel}
          disabled={disabled}
          value={draft}
          onFocus={(e) => {
            setFocused(true);
            e.currentTarget.select();
          }}
          onBlur={() => {
            setFocused(false);
            commitParsed(draft);
          }}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={handleKeyDown}
          className={cn(
            'webui-number-input min-w-0 flex-1 bg-transparent text-right font-mono text-xs',
            'font-medium text-[color:var(--ui-text)] tabular-nums outline-none',
          )}
        />
        {unit && (
          <span className="ml-1 shrink-0 select-none font-mono text-xs text-[color:var(--ui-text-muted)]">
            {unit}
          </span>
        )}
      </div>

      {defaultValue !== undefined && resetLabel && (
        <Tooltip content={resetLabel} side="top">
          <Button
            variant="ghost"
            size="icon"
            disabled={disabled || !canReset}
            aria-label={resetLabel}
            className="h-8 w-8 shrink-0"
            onClick={() => {
              const next = roundToDecimals(defaultValue, decimals);
              setDraft(formatNumber(next, decimals));
              onValueChange(next);
              onValueCommit(next);
            }}
          >
            <RotateCcw className="size-3.5" />
          </Button>
        </Tooltip>
      )}
    </div>
  );
}
