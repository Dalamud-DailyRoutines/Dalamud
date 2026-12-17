import { Button, InlineCode, SegmentedControl, Slider, Tooltip } from '@dalamud-dr/ui';
import { Bell, Palette, RotateCcw } from 'lucide-react';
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
import { ThemeStudioSection } from './ThemeStudioSection';

interface LookSettingsTabProps {
  messages: UiMessages;
  settings: HubSettingsSnapshot;
  query: string;
  isSearching: boolean;
}

export function hasLookSearchMatch(messages: UiMessages, query: string): boolean {
  const f = messages.hub.settings.items;
  return (
    matchesKeywords(query, f.themeKeywords) ||
    matchesKeywords(query, f.uiScaleKeywords) ||
    matchesKeywords(query, f.uiBackendKeywords) ||
    matchesKeywords(query, f.hideOnUiHideKeywords) ||
    matchesKeywords(query, f.hideOnCutsceneKeywords) ||
    matchesKeywords(query, f.hideOnGposeKeywords) ||
    matchesKeywords(query, f.multiMonitorKeywords) ||
    matchesKeywords(query, f.dockingKeywords) ||
    matchesKeywords(query, f.reduceMotionsKeywords) ||
    matchesKeywords(query, f.showTsmKeywords) ||
    matchesKeywords(query, f.defaultInstalledKeywords) ||
    matchesKeywords(query, f.gamepadNavKeywords) ||
    matchesKeywords(query, f.imeOpacityKeywords)
  );
}

export function LookSettingsTab({ messages, settings, query, isSearching }: LookSettingsTabProps) {
  const t = messages.hub.settings;
  const sec = t.sections;
  const f = t.items;

  const [uiScalePercent, setUiScalePercent] = useState(
    Math.round(settings.look.globalUiScale * 100),
  );
  const [imeOpacity, setImeOpacity] = useState(settings.look.imeStateIndicatorOpacity);

  useEffect(() => {
    setUiScalePercent(Math.round(settings.look.globalUiScale * 100));
    setImeOpacity(settings.look.imeStateIndicatorOpacity);
  }, [settings.look.globalUiScale, settings.look.imeStateIndicatorOpacity]);

  const themeMatch = matchesKeywords(query, f.themeKeywords);
  const scaleMatch = matchesKeywords(query, f.uiScaleKeywords);
  const legacyMatch = matchesKeywords(query, f.uiBackendKeywords);
  const hideUiMatch = matchesKeywords(query, f.hideOnUiHideKeywords);
  const cutsceneMatch = matchesKeywords(query, f.hideOnCutsceneKeywords);
  const gposeMatch = matchesKeywords(query, f.hideOnGposeKeywords);
  const multiMonMatch = matchesKeywords(query, f.multiMonitorKeywords);
  const dockingMatch = matchesKeywords(query, f.dockingKeywords);
  const motionMatch = matchesKeywords(query, f.reduceMotionsKeywords);
  const tsmMatch = matchesKeywords(query, f.showTsmKeywords);
  const defaultInstalledMatch = matchesKeywords(query, f.defaultInstalledKeywords);
  const gamepadMatch = matchesKeywords(query, f.gamepadNavKeywords);
  const imeMatch = matchesKeywords(query, f.imeOpacityKeywords);

  if (isSearching && !hasLookSearchMatch(messages, query)) {
    return null;
  }

  const computedPx = ((16 * uiScalePercent) / 100).toFixed(1).replace(/\.0$/, '');

  return (
    <div className="space-y-3">
      {isSearching && <SectionHeader label={t.tabs.look} />}
      {themeMatch && <ThemeStudioSection theme={settings.theme} t={t.themeStudio} />}

      {(scaleMatch || legacyMatch) && (
        <SettingsGroup title={sec.lookScaleMode}>
          {scaleMatch && (
            <div className="flex flex-wrap items-center justify-between gap-3 px-3 py-2">
              <span className="text-[color:var(--ui-text)]">{f.uiScaleLabel}</span>
              <div className="flex min-w-44 max-w-72 flex-1 items-center gap-2">
                <Slider
                  min={80}
                  max={200}
                  step={5}
                  value={uiScalePercent}
                  aria-label={f.uiScaleLabel}
                  onValueChange={setUiScalePercent}
                  onValueCommit={(next) => patchSetting({ globalUiScale: Number((next / 100).toFixed(2)) })}
                />
                <span className="shrink-0 text-right font-mono text-xs text-[color:var(--ui-text)] tabular-nums">
                  {uiScalePercent}% · {computedPx}px
                </span>
                <Tooltip content={f.uiScaleReset} side="top">
                  <Button
                    variant="ghost"
                    size="icon"
                    disabled={uiScalePercent === 100}
                    aria-label={f.uiScaleReset}
                    onClick={() => {
                      setUiScalePercent(100);
                      patchSetting({ globalUiScale: 1.0 });
                    }}
                  >
                    <RotateCcw className="size-3" />
                  </Button>
                </Tooltip>
              </div>
            </div>
          )}
          {legacyMatch && (
            <SettingRow
              label={
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  <span>{f.uiBackendLabel}</span>
                  <InlineCode>/xlsettings webui | legacy</InlineCode>
                </span>
              }
            >
              <SegmentedControl
                size="xs"
                value={settings.look.useLegacyUi ? 'imgui' : 'webui'}
                options={[
                  { value: 'webui', label: 'WebUI' },
                  { value: 'imgui', label: 'ImGui' },
                ]}
                onValueChange={(next) => patchSetting({ useLegacyUi: next === 'imgui' })}
              />
            </SettingRow>
          )}
        </SettingsGroup>
      )}

      {(hideUiMatch || cutsceneMatch || gposeMatch) && (
        <SettingsGroup title={sec.lookAutoHide}>
          {hideUiMatch && (
            <ToggleRow
              label={f.hideOnUiHideLabel}
              value={settings.look.toggleUiHide}
              onToggle={(v) => patchSetting({ toggleUiHide: v })}
            />
          )}
          {cutsceneMatch && (
            <ToggleRow
              label={f.hideOnCutsceneLabel}
              value={settings.look.toggleUiHideDuringCutscenes}
              onToggle={(v) => patchSetting({ toggleUiHideDuringCutscenes: v })}
            />
          )}
          {gposeMatch && (
            <ToggleRow
              label={f.hideOnGposeLabel}
              value={settings.look.toggleUiHideDuringGpose}
              onToggle={(v) => patchSetting({ toggleUiHideDuringGpose: v })}
            />
          )}
        </SettingsGroup>
      )}

      {(multiMonMatch ||
        dockingMatch ||
        motionMatch ||
        tsmMatch ||
        defaultInstalledMatch ||
        gamepadMatch ||
        imeMatch) && (
        <SettingsGroup title={sec.lookWindow}>
          {multiMonMatch && (
            <ToggleRow
              label={f.multiMonitorLabel}
              value={settings.look.multiMonitorWindows}
              onToggle={(v) => patchSetting({ multiMonitorWindows: v })}
            />
          )}
          {dockingMatch && (
            <ToggleRow
              label={f.dockingLabel}
              value={settings.look.isDocking}
              onToggle={(v) => patchSetting({ isDocking: v })}
            />
          )}
          {motionMatch && (
            <ToggleRow
              label={f.reduceMotionsLabel}
              value={settings.look.reduceMotions}
              onToggle={(v) => patchSetting({ reduceMotions: v })}
            />
          )}
          {tsmMatch && (
            <ToggleRow
              label={f.showTsmLabel}
              value={settings.look.showTsm}
              onToggle={(v) => patchSetting({ showTsm: v })}
            />
          )}
          {defaultInstalledMatch && (
            <ToggleRow
              label={f.defaultInstalledLabel}
              value={settings.look.openInstalledByDefault}
              onToggle={(v) => patchSetting({ openInstalledByDefault: v })}
            />
          )}
          {gamepadMatch && (
            <ToggleRow
              label={f.gamepadNavLabel}
              value={settings.look.enableGamepadNav}
              onToggle={(v) => patchSetting({ enableGamepadNav: v })}
            />
          )}
          {imeMatch && (
            <div className="flex flex-wrap items-center justify-between gap-3 px-3 py-2">
              <span className="text-[color:var(--ui-text)]">{f.imeOpacityLabel}</span>
              <div className="flex min-w-36 max-w-60 flex-1 items-center gap-2">
                <Slider
                  min={0}
                  max={100}
                  step={1}
                  value={Math.round(imeOpacity * 100)}
                  aria-label={f.imeOpacityLabel}
                  onValueChange={(raw) => setImeOpacity(raw / 100)}
                  onValueCommit={(raw) => {
                    const val = raw / 100;
                    setImeOpacity(val);
                    patchSetting({ imeStateIndicatorOpacity: val });
                  }}
                />
                <span className="w-10 shrink-0 text-right font-mono tabular-nums text-[color:var(--ui-text)]">
                  {Math.round(imeOpacity * 100)}%
                </span>
              </div>
            </div>
          )}
        </SettingsGroup>
      )}

      {!isSearching && (
        <div className="flex flex-wrap items-center gap-2 pt-0.5">
          <span className="mr-1 text-[11px] font-medium text-[color:var(--ui-text-muted)]">
            {sec.lookLegacyTools}:
          </span>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => void invokeSafe('hub.action.openStyleEditor')}
          >
            <Palette className="size-3" />
            <span>{t.openStyleEditor}</span>
          </Button>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => void invokeSafe('hub.action.openNotificationPositioner')}
          >
            <Bell className="size-3" />
            <span>{t.openNotificationPos}</span>
          </Button>
        </div>
      )}
    </div>
  );
}
