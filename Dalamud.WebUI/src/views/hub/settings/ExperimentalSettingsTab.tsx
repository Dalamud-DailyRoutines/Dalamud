import { Badge, Button, Input, Select } from '@dalamud-dr/ui';
import { Check, RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { HubSettingsSnapshot } from '../types';
import {
  SectionHeader,
  SettingRow,
  SettingsGroup,
  SliderRow,
  ToggleRow,
  matchesKeywords,
  patchSetting,
} from './SettingsRows';

interface ExperimentalSettingsTabProps {
  messages: UIMessages;
  settings: HubSettingsSnapshot;
  query: string;
  isSearching: boolean;
}

export function hasExperimentalSearchMatch(messages: UIMessages, query: string): boolean {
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
    <div className="space-y-4">
      {isSearching && <SectionHeader label={t.tabs.experimental} />}

      {(devModeMatch || mcpMatch) && (
        <SettingsGroup title={sec.expDebug}>
          {devModeMatch && (
            <ToggleRow
              label={f.devModeLabel}
              description={f.devModeDesc}
              value={settings.experimental.devMode}
              onToggle={(v) => patchSetting({ devMode: v })}
            />
          )}
          {mcpMatch && (
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium text-[color:var(--ui-text)]">{f.mcpPortLabel}</span>
                  <Badge
                    variant={settings.experimental.mcpRunning ? 'secondary' : 'outline'}
                    className="text-xs"
                  >
                    {settings.experimental.mcpRunning ? t.mcpRunning : t.mcpStopped}
                  </Badge>
                </div>
                <div className="text-xs leading-relaxed text-[color:var(--ui-text-muted)]">
                  {f.mcpPortDesc}
                </div>
                <div className="font-mono text-xs text-[color:var(--ui-text-muted)]">
                  {settings.experimental.mcpRunning
                    ? `http://127.0.0.1:${settings.experimental.mcpPort}/mcp/`
                    : (settings.experimental.mcpError ?? t.mcpStopped)}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <Input
                  value={mcpPortInput}
                  aria-label={f.mcpPortLabel}
                  onChange={(e) => setMcpPortInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      patchSetting({ mcpPort: Number(mcpPortInput) || 0 });
                    }
                  }}
                  className="h-8 w-24 font-mono text-xs tabular-nums"
                />
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => patchSetting({ mcpPort: Number(mcpPortInput) || 0 })}
                >
                  <Check className="size-3.5" />
                  <span>{t.saveBtn}</span>
                </Button>
                {!settings.experimental.mcpRunning && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void invokeSafe('hub.action.retryMcp')}
                  >
                    <RefreshCw className="size-3.5" />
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
            <SliderRow
              label={f.blurStrengthLabel}
              description={f.blurStrengthDesc}
              sliderProps={{
                min: 0,
                max: 10,
                step: 0.1,
                decimals: 1,
                value: blurScale,
                ariaLabel: f.blurStrengthLabel,
                onValueChange: setBlurScale,
                onValueCommit: (next) => {
                  setBlurScale(next);
                  patchSetting({ backgroundBlurStrength: next });
                },
              }}
            />
          )}
          {reshadeMatch && (
            <SettingRow label={f.reshadeModeLabel} description={f.reshadeModeDesc}>
              <Select
                size="sm"
                align="end"
                value={settings.experimental.reshadeHandlingMode}
                options={settings.experimental.reshadeModes.map((m) => ({ value: m, label: m }))}
                onValueChange={(val) => patchSetting({ reshadeHandlingMode: val })}
                className="min-w-40 max-w-60"
              />
            </SettingRow>
          )}
        </SettingsGroup>
      )}
    </div>
  );
}
