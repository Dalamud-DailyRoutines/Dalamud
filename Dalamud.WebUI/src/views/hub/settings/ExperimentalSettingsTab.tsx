import { Button, Input, Select, Slider } from '@dalamud-dr/ui';
import { Check, RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { type UiMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { HubSettingsSnapshot } from '../types';
import {
  SectionHeader,
  SettingRow,
  SettingsGroup,
  ToggleRow,
  matchesKeywords,
  patchSetting,
} from './SettingsRows';

interface ExperimentalSettingsTabProps {
  messages: UiMessages;
  settings: HubSettingsSnapshot;
  query: string;
  isSearching: boolean;
}

export function hasExperimentalSearchMatch(messages: UiMessages, query: string): boolean {
  const f = messages.hub.settings.items;
  return (
    matchesKeywords(query, f.devModeKeywords) ||
    matchesKeywords(query, f.mcpPortKeywords) ||
    matchesKeywords(query, f.blurStrengthKeywords) ||
    matchesKeywords(query, f.reshadeModeKeywords)
  );
}

export function ExperimentalSettingsTab({
  messages,
  settings,
  query,
  isSearching,
}: ExperimentalSettingsTabProps) {
  const t = messages.hub.settings;
  const sec = t.sections;
  const f = t.items;

  const [mcpPortInput, setMcpPortInput] = useState(String(settings.experimental.mcpPort));
  const [blurScale, setBlurScale] = useState(settings.experimental.backgroundBlurStrength);

  useEffect(() => {
    setMcpPortInput(String(settings.experimental.mcpPort));
    setBlurScale(settings.experimental.backgroundBlurStrength);
  }, [settings.experimental.mcpPort, settings.experimental.backgroundBlurStrength]);

  const devModeMatch = matchesKeywords(query, f.devModeKeywords);
  const mcpMatch = matchesKeywords(query, f.mcpPortKeywords);
  const blurStrengthMatch = matchesKeywords(query, f.blurStrengthKeywords);
  const reshadeMatch = matchesKeywords(query, f.reshadeModeKeywords);

  if (isSearching && !hasExperimentalSearchMatch(messages, query)) {
    return null;
  }

  return (
    <div className="space-y-3">
      {isSearching && <SectionHeader label={t.tabs.experimental} />}

      {(devModeMatch || mcpMatch) && (
        <SettingsGroup title={sec.expDebug}>
          {devModeMatch && (
            <ToggleRow
              label={f.devModeLabel}
              value={settings.experimental.devMode}
              onToggle={(v) => patchSetting({ devMode: v })}
            />
          )}
          {mcpMatch && (
            <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
              <div>
                <div className="text-[color:var(--ui-text)]">{f.mcpPortLabel}</div>
                <div className="font-mono text-[10.5px] text-[color:var(--ui-text-muted)]">
                  {settings.experimental.mcpRunning
                    ? `http://127.0.0.1:${settings.experimental.mcpPort}/mcp/`
                    : (settings.experimental.mcpError ?? t.mcpStopped)}
                </div>
              </div>
              <div className="flex items-center gap-1.5">
                <Input
                  value={mcpPortInput}
                  aria-label={f.mcpPortLabel}
                  onChange={(e) => setMcpPortInput(e.target.value)}
                  className="h-7 w-24 font-mono tabular-nums"
                />
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => patchSetting({ mcpPort: Number(mcpPortInput) || 0 })}
                >
                  <Check className="size-3" />
                  <span>{t.saveBtn}</span>
                </Button>
                {!settings.experimental.mcpRunning && (
                  <Button
                    variant="outline"
                    size="xs"
                    onClick={() => void invokeSafe('hub.action.retryMcp')}
                  >
                    <RefreshCw className="size-3" />
                    <span>{t.retryMcp}</span>
                  </Button>
                )}
              </div>
            </div>
          )}
        </SettingsGroup>
      )}

      {(blurStrengthMatch || reshadeMatch) && (
        <SettingsGroup title={sec.expRender}>
          {blurStrengthMatch && (
            <div className="flex flex-wrap items-center justify-between gap-3 px-3 py-2">
              <span className="text-[color:var(--ui-text)]">{f.blurStrengthLabel}</span>
              <div className="flex min-w-36 max-w-60 flex-1 items-center gap-2">
                <Slider
                  min={0}
                  max={100}
                  step={1}
                  value={Math.round(blurScale * 10)}
                  aria-label={f.blurStrengthLabel}
                  onValueChange={(raw) => setBlurScale(raw / 10)}
                  onValueCommit={(raw) => {
                    const next = raw / 10;
                    setBlurScale(next);
                    patchSetting({ backgroundBlurStrength: next });
                  }}
                />
                <span className="w-10 shrink-0 text-right font-mono tabular-nums text-[color:var(--ui-text)]">
                  {blurScale.toFixed(1)}
                </span>
              </div>
            </div>
          )}
          {reshadeMatch && (
            <SettingRow label={f.reshadeModeLabel}>
              <Select
                size="xs"
                align="end"
                value={settings.experimental.reshadeHandlingMode}
                options={settings.experimental.reshadeModes.map((m) => ({ value: m, label: m }))}
                onValueChange={(val) => patchSetting({ reshadeHandlingMode: val })}
                className="min-w-36 max-w-56"
              />
            </SettingRow>
          )}
        </SettingsGroup>
      )}
    </div>
  );
}
