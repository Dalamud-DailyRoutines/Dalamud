import { ScrollArea, Skeleton, Surface } from '@dalamud-dr/ui';
import { useEffect, useRef, useState } from 'react';
import { NumericSlider } from '@/components/NumericSlider';
import { type UIMessages } from '@/i18n/messages';
import { type HitchSettingsDto } from './DiagnosticsTypes';

interface HitchTabProps {
  hasSnapshot: boolean;
  t: UIMessages['diagnostics'];
  hitch: HitchSettingsDto | undefined;
  onCommitHitch: (patch: Partial<HitchSettingsDto>) => void;
}

export function HitchTab({ hasSnapshot, t, hitch, onCommitHitch }: HitchTabProps) {
  const [draft, setDraft] = useState<HitchSettingsDto>({
    uiBuilderHitch: 50,
    frameworkUpdateHitch: 50,
    gameNetworkUpHitch: 50,
    gameNetworkDownHitch: 50,
  });
  const activeKeyRef = useRef<keyof HitchSettingsDto | null>(null);

  useEffect(() => {
    if (!hitch || activeKeyRef.current !== null) return;
    setDraft(hitch);
  }, [
    hitch?.uiBuilderHitch,
    hitch?.frameworkUpdateHitch,
    hitch?.gameNetworkUpHitch,
    hitch?.gameNetworkDownHitch,
  ]);

  const rows: readonly { key: keyof HitchSettingsDto; label: string; desc: string }[] = [
    { key: 'uiBuilderHitch', label: t.hitch.uiBuilder, desc: t.hitch.uiBuilderDesc },
    { key: 'frameworkUpdateHitch', label: t.hitch.frameworkUpdate, desc: t.hitch.frameworkUpdateDesc },
    { key: 'gameNetworkUpHitch', label: t.hitch.gameNetworkUp, desc: t.hitch.gameNetworkUpDesc },
    { key: 'gameNetworkDownHitch', label: t.hitch.gameNetworkDown, desc: t.hitch.gameNetworkDownDesc },
  ];

  return (
    <Surface
      material="gaussian"
      blur={3.6}
      className="flex min-h-0 flex-1 flex-col overflow-hidden p-4"
    >
      <ScrollArea className="min-h-0 flex-1 space-y-3.5 pr-1">
        <p className="text-sm leading-relaxed text-[color:var(--ui-text-muted)]">{t.hitch.desc}</p>
        {!hasSnapshot ? (
          <div className="space-y-3">
            {rows.map((row) => (
              <div
                key={row.key}
                className={
                  'space-y-2 rounded-xl border border-[color:var(--ui-border)] ' +
                  'bg-[color:var(--ui-surface-card)] px-4 py-3'
                }
              >
                <div className="flex items-center justify-between gap-2">
                  <Skeleton className="h-4 w-40" />
                  <Skeleton className="h-7 w-20 rounded-lg" />
                </div>
                <Skeleton className="h-4 w-full rounded-full" />
              </div>
            ))}
          </div>
        ) : (
          <div className="space-y-3">
            {rows.map((row) => (
              <HitchSliderRow
                key={row.key}
                label={row.label}
                description={row.desc}
                resetLabel={t.hitch.resetDefault}
                value={draft[row.key]}
                onValueChange={(next) => {
                  activeKeyRef.current = row.key;
                  setDraft((cur) => ({ ...cur, [row.key]: next }));
                }}
                onValueCommit={(next) => {
                  activeKeyRef.current = null;
                  setDraft((cur) => ({ ...cur, [row.key]: next }));
                  onCommitHitch({ [row.key]: next });
                }}
              />
            ))}
          </div>
        )}
      </ScrollArea>
    </Surface>
  );
}

function HitchSliderRow({
  label,
  description,
  resetLabel,
  value,
  onValueChange,
  onValueCommit,
}: {
  label: string;
  description: string;
  resetLabel: string;
  value: number;
  onValueChange: (value: number) => void;
  onValueCommit: (value: number) => void;
}) {
  return (
    <div
      className={
        'space-y-2.5 rounded-xl border border-[color:var(--ui-border)] ' +
        'bg-[color:var(--ui-surface-card)] px-4 py-3'
      }
    >
      <div className="space-y-0.5">
        <div className="text-sm font-semibold text-[color:var(--ui-text)]">{label}</div>
        <div className="text-xs text-[color:var(--ui-text-muted)]">{description}</div>
      </div>
      <NumericSlider
        min={1}
        max={500}
        step={1}
        unit="ms"
        value={Math.round(value)}
        defaultValue={50}
        resetLabel={resetLabel}
        ariaLabel={label}
        onValueChange={onValueChange}
        onValueCommit={onValueCommit}
      />
    </div>
  );
}
