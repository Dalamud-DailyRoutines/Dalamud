import {
  Badge,
  Button,
  ColorPicker,
  SegmentedControl,
  Slider,
  Switch,
  Textarea,
  TogglePill,
} from '@dalamud-dr/ui';
import { Check, Code, Copy, Palette, RotateCcw } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { type UiMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { WebUiThemeDto } from '../types';
import { patchTheme } from './SettingsRows';

interface ThemeStudioSectionProps {
  theme: WebUiThemeDto;
  t: UiMessages['hub']['settings']['themeStudio'];
}

export function ThemeStudioSection({ theme, t }: ThemeStudioSectionProps) {
  const [radiusPx, setRadiusPx] = useState(theme.radiusPx);
  const [blurScale, setBlurScale] = useState(theme.blurScale);
  const [cssOpen, setCssOpen] = useState(false);
  const [cssDraft, setCssDraft] = useState(theme.cssExport);
  const [cssError, setCssError] = useState(false);
  const [copied, setCopied] = useState(false);

  const pendingPatchRef = useRef<Record<string, unknown>>({});
  const lastSentAtRef = useRef(0);
  const throttleTimerRef = useRef<number | null>(null);
  const commitTimerRef = useRef<number | null>(null);
  const copiedTimerRef = useRef<number | null>(null);

  useEffect(() => {
    setRadiusPx(theme.radiusPx);
    setBlurScale(theme.blurScale);
    if (!cssOpen) {
      setCssDraft(theme.cssExport);
    }
  }, [theme.radiusPx, theme.blurScale, theme.cssExport, cssOpen]);

  useEffect(() => {
    return () => {
      if (throttleTimerRef.current !== null) window.clearTimeout(throttleTimerRef.current);
      if (commitTimerRef.current !== null) window.clearTimeout(commitTimerRef.current);
      if (copiedTimerRef.current !== null) window.clearTimeout(copiedTimerRef.current);
    };
  }, []);

  const flushThemeNow = (values: Record<string, unknown>) => {
    if (throttleTimerRef.current !== null) {
      window.clearTimeout(throttleTimerRef.current);
      throttleTimerRef.current = null;
    }
    if (commitTimerRef.current !== null) {
      window.clearTimeout(commitTimerRef.current);
      commitTimerRef.current = null;
    }
    const merged = { ...pendingPatchRef.current, ...values };
    pendingPatchRef.current = {};
    patchTheme({ ...merged, commit: true });
  };

  const patchThemeLive = (values: Record<string, unknown>) => {
    pendingPatchRef.current = { ...pendingPatchRef.current, ...values };
    const now = performance.now();

    const flushPreview = () => {
      throttleTimerRef.current = null;
      lastSentAtRef.current = performance.now();
      const merged = pendingPatchRef.current;
      if (Object.keys(merged).length > 0) {
        patchTheme({ ...merged, commit: false });
      }
    };

    if (now - lastSentAtRef.current >= 100) {
      if (throttleTimerRef.current !== null) window.clearTimeout(throttleTimerRef.current);
      flushPreview();
    } else if (throttleTimerRef.current === null) {
      throttleTimerRef.current = window.setTimeout(flushPreview, 100 - (now - lastSentAtRef.current));
    }

    if (commitTimerRef.current !== null) window.clearTimeout(commitTimerRef.current);
    commitTimerRef.current = window.setTimeout(() => {
      commitTimerRef.current = null;
      const merged = pendingPatchRef.current;
      pendingPatchRef.current = {};
      if (Object.keys(merged).length > 0) {
        patchTheme({ ...merged, commit: true });
      }
    }, 350);
  };

  const presets: readonly { value: string; label: string }[] = [
    { value: 'default', label: t.presets.default },
    { value: 'midnight', label: t.presets.midnight },
    { value: 'rose', label: t.presets.rose },
    { value: 'emerald', label: t.presets.emerald },
    { value: 'light', label: t.presets.light },
  ];

  const activePreset = presets.some((p) => p.value === theme.presetId) ? theme.presetId : '';

  const colorFields: readonly { key: string; label: string; value: string; showAlpha?: boolean }[] = [
    { key: 'accent', label: t.accent, value: theme.accent, showAlpha: false },
    { key: 'surfaceAcrylic', label: t.surfaceAcrylic, value: theme.surfaceAcrylic, showAlpha: true },
    { key: 'surfaceGaussian', label: t.surfaceGaussian, value: theme.surfaceGaussian, showAlpha: true },
    { key: 'textColor', label: t.textColor, value: theme.textColor, showAlpha: false },
    { key: 'borderColor', label: t.borderColor, value: theme.borderColor, showAlpha: true },
  ];

  const handleCopyCss = async () => {
    try {
      await navigator.clipboard?.writeText(theme.cssExport);
      if (copiedTimerRef.current !== null) window.clearTimeout(copiedTimerRef.current);
      setCopied(true);
      copiedTimerRef.current = window.setTimeout(() => {
        copiedTimerRef.current = null;
        setCopied(false);
      }, 1400);
    } catch (err) {
      console.warn('ThemeStudio: failed to copy CSS', err);
    }
  };

  const handleApplyCss = async () => {
    const res = await invokeSafe<{ ok?: boolean }>('hub.theme.importCss', { css: cssDraft });
    if (!res || res.ok === false) {
      setCssError(true);
    } else {
      setCssError(false);
      setCssOpen(false);
    }
  };

  return (
    <div
      className={
        '@container space-y-2.5 rounded-xl border border-[color:var(--ui-border)] ' +
        'bg-[color:var(--ui-surface-card)] p-3'
      }
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-1.5 text-xs font-bold text-[color:var(--ui-text)]">
            <span>{t.title}</span>
            {theme.presetId === 'custom' && (
              <Badge variant="outline" className="text-[9.5px]">
                {t.presets.custom}
              </Badge>
            )}
          </div>
          <p className="mt-0.5 text-[11px] text-[color:var(--ui-text-muted)]">{t.subtitle}</p>
        </div>
        <SegmentedControl
          size="xs"
          value={activePreset}
          options={presets}
          onValueChange={(presetId) => void invokeSafe('hub.theme.preset', { presetId })}
          className="max-w-full flex-wrap"
        />
      </div>

      <div className="grid grid-cols-12 gap-2">
        {colorFields.map((field) => (
          <div
            key={field.key}
            className={
              'col-span-12 flex items-center justify-between gap-2 rounded-lg ' +
              'border border-[color:var(--ui-border-subtle)] px-2.5 py-1.5 @sm:col-span-6'
            }
          >
            <span className="shrink-0 text-xs text-[color:var(--ui-text)]">{field.label}</span>
            <ColorPicker
              value={field.value}
              showAlpha={field.showAlpha}
              className="min-w-0"
              onValueChange={(next) => patchThemeLive({ [field.key]: next })}
            />
          </div>
        ))}
      </div>

      <div className="grid grid-cols-12 gap-2">
        <div
          className={
            'col-span-12 flex min-w-0 items-center justify-between gap-3 rounded-lg ' +
            'border border-[color:var(--ui-border-subtle)] px-2.5 py-1.5 @sm:col-span-6'
          }
        >
          <span className="shrink-0 text-xs text-[color:var(--ui-text)]">{t.radiusPx}</span>
          <div className="flex min-w-0 max-w-52 flex-1 items-center gap-2">
            <Slider
              min={4}
              max={24}
              step={1}
              value={Math.round(radiusPx)}
              aria-label={t.radiusPx}
              onValueChange={(next) => {
                setRadiusPx(next);
                patchThemeLive({ radiusPx: next });
              }}
              onValueCommit={(next) => flushThemeNow({ radiusPx: next })}
            />
            <span
              className={
                'w-10 shrink-0 text-right font-mono text-[10.5px] tabular-nums ' +
                'text-[color:var(--ui-text-muted)]'
              }
            >
              {Math.round(radiusPx)}px
            </span>
          </div>
        </div>
        <div
          className={
            'col-span-12 flex min-w-0 items-center justify-between gap-3 rounded-lg ' +
            'border border-[color:var(--ui-border-subtle)] px-2.5 py-1.5 @sm:col-span-6'
          }
        >
          <span className="shrink-0 text-xs text-[color:var(--ui-text)]">{t.blurScale}</span>
          <div className="flex min-w-0 max-w-52 flex-1 items-center gap-2">
            <Slider
              min={0}
              max={15}
              step={1}
              value={Math.round(blurScale * 10)}
              aria-label={t.blurScale}
              onValueChange={(raw) => {
                const next = raw / 10;
                setBlurScale(next);
                patchThemeLive({ blurScale: next });
              }}
              onValueCommit={(raw) => flushThemeNow({ blurScale: raw / 10 })}
            />
            <span
              className={
                'w-10 shrink-0 text-right font-mono text-[10.5px] tabular-nums ' +
                'text-[color:var(--ui-text-muted)]'
              }
            >
              {blurScale.toFixed(1)}x
            </span>
          </div>
        </div>
      </div>

      <div className="flex items-center justify-between gap-3 border-t border-[color:var(--ui-border-subtle)] pt-2">
        <span className="text-xs text-[color:var(--ui-text)]">{t.syncToImGui}</span>
        <Switch
          checked={theme.syncToImGui}
          aria-label={t.syncToImGui}
          onCheckedChange={(checked) => patchTheme({ syncToImGui: checked, commit: true })}
        />
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <Button
          variant="secondary"
          size="xs"
          onClick={() => void invokeSafe('hub.theme.extractFromImGui')}
        >
          <Palette className="size-3" />
          <span>{t.extractFromImGui}</span>
        </Button>
        <TogglePill
          active={cssOpen}
          onClick={() => {
            setCssDraft(theme.cssExport);
            setCssError(false);
            setCssOpen((v) => !v);
          }}
        >
          <Code className="size-3" />
          <span>{t.cssPanelBtn}</span>
        </TogglePill>
        <Button
          variant="outline"
          size="xs"
          onClick={() => void invokeSafe('hub.theme.reset')}
          className="ml-auto"
        >
          <RotateCcw className="size-3" />
          <span>{t.resetTheme}</span>
        </Button>
      </div>

      {cssOpen && (
        <div className="space-y-2 rounded-lg border border-[color:var(--ui-border-subtle)] p-2.5">
          <Textarea
            value={cssDraft}
            onChange={(e) => {
              setCssDraft(e.target.value);
              if (cssError) setCssError(false);
            }}
            rows={5}
            placeholder={t.cssPlaceholder}
            className="resize-y font-mono text-[11px]"
          />
          {cssError && <div className="text-[11px] text-rose-600 dark:text-rose-400">{t.invalidCss}</div>}
          <div className="flex items-center justify-end gap-1.5">
            <Button variant="outline" size="xs" onClick={() => void handleCopyCss()}>
              {copied ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              <span>{copied ? t.copied : t.copyCss}</span>
            </Button>
            <Button variant="pillBlue" size="xs" onClick={() => void handleApplyCss()}>
              <Check className="size-3" />
              <span>{t.applyCss}</span>
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
