import {
  Badge,
  Button,
  ColorPicker,
  SegmentedControl,
  Switch,
  Textarea,
  TogglePill,
} from '@dalamud-dr/ui';
import { Check, Code, Copy, Palette, RotateCcw } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { NumericSlider } from '@/components/NumericSlider';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { WebUIThemeDto } from '../types';
import { patchTheme } from './SettingsRows';

interface ThemeStudioSectionProps {
  theme: WebUIThemeDto;
  t: UIMessages['hub']['settings']['themeStudio'];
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
        '@container space-y-3 rounded-xl border border-[color:var(--ui-border)] ' +
        'bg-[color:var(--ui-surface-card)] p-4'
      }
    >
      <div className="flex flex-wrap items-start justify-between gap-2.5">
        <div>
          <div className="flex items-center gap-2 text-base font-bold text-[color:var(--ui-text)]">
            <span>{t.title}</span>
            {theme.presetId === 'custom' && (
              <Badge variant="outline" className="text-xs">
                {t.presets.custom}
              </Badge>
            )}
          </div>
          <p className="mt-0.5 text-sm text-[color:var(--ui-text)]/78">{t.subtitle}</p>
        </div>
        <SegmentedControl
          size="sm"
          value={activePreset}
          options={presets}
          onValueChange={(presetId) => void invokeSafe('hub.theme.preset', { presetId })}
          className="max-w-full flex-wrap"
        />
      </div>

      <div className="grid grid-cols-12 gap-2.5">
        {colorFields.map((field) => (
          <div
            key={field.key}
            className={
              'col-span-12 flex items-center justify-between gap-2 rounded-lg ' +
              'border border-[color:var(--ui-border-subtle)] px-3 py-2 @sm:col-span-6'
            }
          >
            <span className="shrink-0 text-sm font-semibold text-[color:var(--ui-text)]">{field.label}</span>
            <ColorPicker
              value={field.value}
              showAlpha={field.showAlpha}
              className="min-w-0"
              onValueChange={(next) => patchThemeLive({ [field.key]: next })}
            />
          </div>
        ))}
      </div>

      <div className="grid grid-cols-12 gap-2.5">
        <div
          className={
            'col-span-12 flex min-w-0 items-center justify-between gap-3 rounded-lg ' +
            'border border-[color:var(--ui-border-subtle)] px-3 py-2 @sm:col-span-6'
          }
        >
          <span className="shrink-0 text-sm font-semibold text-[color:var(--ui-text)]">{t.radiusPx}</span>
          <NumericSlider
            min={4}
            max={24}
            step={1}
            unit="px"
            value={Math.round(radiusPx)}
            ariaLabel={t.radiusPx}
            inputWidthClass="w-20"
            className="max-w-56"
            onValueChange={(next) => {
              setRadiusPx(next);
              patchThemeLive({ radiusPx: next });
            }}
            onValueCommit={(next) => flushThemeNow({ radiusPx: next })}
          />
        </div>
        <div
          className={
            'col-span-12 flex min-w-0 items-center justify-between gap-3 rounded-lg ' +
            'border border-[color:var(--ui-border-subtle)] px-3 py-2 @sm:col-span-6'
          }
        >
          <span className="shrink-0 text-sm font-semibold text-[color:var(--ui-text)]">{t.blurScale}</span>
          <NumericSlider
            min={0}
            max={2}
            step={0.1}
            decimals={1}
            unit="x"
            value={blurScale}
            ariaLabel={t.blurScale}
            inputWidthClass="w-20"
            className="max-w-56"
            onValueChange={(next) => {
              setBlurScale(next);
              patchThemeLive({ blurScale: next });
            }}
            onValueCommit={(next) => flushThemeNow({ blurScale: next })}
          />
        </div>
      </div>

      <div className="flex items-center justify-between gap-3 border-t border-[color:var(--ui-border-subtle)] pt-2.5">
        <span className="text-base font-semibold text-[color:var(--ui-text)]">{t.syncToImGui}</span>
        <Switch
          checked={theme.syncToImGui}
          aria-label={t.syncToImGui}
          onCheckedChange={(checked) => patchTheme({ syncToImGui: checked, commit: true })}
        />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          onClick={() => void invokeSafe('hub.theme.extractFromImGui')}
        >
          <Palette className="size-3.5" />
          <span>{t.extractFromImGui}</span>
        </Button>
        <TogglePill
          size="sm"
          active={cssOpen}
          onClick={() => {
            setCssDraft(theme.cssExport);
            setCssError(false);
            setCssOpen((v) => !v);
          }}
        >
          <Code className="size-3.5" />
          <span>{t.cssPanelBtn}</span>
        </TogglePill>
        <Button
          variant="outline"
          size="sm"
          onClick={() => void invokeSafe('hub.theme.reset')}
          className="ml-auto"
        >
          <RotateCcw className="size-3.5" />
          <span>{t.resetTheme}</span>
        </Button>
      </div>

      {cssOpen && (
        <div className="space-y-2.5 rounded-lg border border-[color:var(--ui-border-subtle)] p-3">
          <Textarea
            value={cssDraft}
            onChange={(e) => {
              setCssDraft(e.target.value);
              if (cssError) setCssError(false);
            }}
            rows={5}
            placeholder={t.cssPlaceholder}
            className="resize-y font-mono text-xs"
          />
          {cssError && <div className="text-xs text-rose-600 dark:text-rose-400">{t.invalidCss}</div>}
          <div className="flex items-center justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => void handleCopyCss()}>
              {copied ? (
                <Check className="size-3.5 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3.5" />
              )}
              <span>{copied ? t.copied : t.copyCss}</span>
            </Button>
            <Button variant="pillBlue" size="sm" onClick={() => void handleApplyCss()}>
              <Check className="size-3.5" />
              <span>{t.applyCss}</span>
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
