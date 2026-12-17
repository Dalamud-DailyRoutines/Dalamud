import { Badge, ScrollArea, Skeleton, Slider, Surface } from '@dalamud-dr/ui';
import { useEffect, useRef, useState } from 'react';
import { type UiMessages } from '@/i18n/messages';
import { type HitchSettingsDto } from './DiagnosticsTypes';

interface HitchTabProps {
  hasSnapshot: boolean;
  t: UiMessages['diagnostics'];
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

  const rows: readonly { key: keyof HitchSettingsDto; label: string }[] = [
    { key: 'uiBuilderHitch', label: t.hitch.uiBuilder },
    { key: 'frameworkUpdateHitch', label: t.hitch.frameworkUpdate },
    { key: 'gameNetworkUpHitch', label: t.hitch.gameNetworkUp },
    { key: 'gameNetworkDownHitch', label: t.hitch.gameNetworkDown },
  ];

  return (
    <Surface
      material="gaussian"
      blur={3.6}
      className="flex min-h-0 flex-1 flex-col overflow-hidden p-3.5"
    >
      <ScrollArea className="min-h-0 flex-1 space-y-3 pr-1">
        <p className="text-xs text-[color:var(--ui-text-muted)]">{t.hitch.desc}</p>
        {!hasSnapshot ? (
          <div className="space-y-3">
            {rows.map((row) => (
              <div
                key={row.key}
                className={
                  'space-y-2 rounded-xl border border-[color:var(--ui-border)] ' +
                  'bg-[color:var(--ui-surface-card)] px-3 py-2.5'
                }
              >
                <div className="flex items-center justify-between gap-2">
                  <Skeleton className="h-3.5 w-36" />
                  <Skeleton className="h-5 w-14 rounded-full" />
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
  value,
  onValueChange,
  onValueCommit,
}: {
  label: string;
  value: number;
  onValueChange: (value: number) => void;
  onValueCommit: (value: number) => void;
}) {
  return (
    <div
      className={
        'rounded-xl border border-[color:var(--ui-border)] ' +
        'bg-[color:var(--ui-surface-card)] px-3 py-2.5'
      }
    >
      <div className="mb-1.5 flex items-center justify-between gap-2 text-xs">
        <span className="font-medium text-[color:var(--ui-text)]">{label}</span>
        <Badge variant="outline" className="font-mono text-[11px] tabular-nums">
          {Math.round(value)} ms
        </Badge>
      </div>
      <Slider
        min={1}
        max={500}
        step={1}
        value={Math.round(value)}
        aria-label={label}
        onValueChange={onValueChange}
        onValueCommit={onValueCommit}
      />
    </div>
  );
}
