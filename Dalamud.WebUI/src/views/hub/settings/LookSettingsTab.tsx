import { Button, InlineCode, SegmentedControl } from '@dalamud-dr/ui';
import { Bell, Palette, RotateCcw, Type } from 'lucide-react';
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
import { ThemeStudioSection } from './ThemeStudioSection';

interface LookSettingsTabProps {
  messages: UIMessages;
  settings: HubSettingsSnapshot;
  query: string;
  isSearching: boolean;
}

export function hasLookSearchMatch(messages: UIMessages, query: string): boolean {
  const f = messages.hub.settings.items;
  return (
    matchesKeywords(query, f.autoExitGamepadNavigation) ||
    matchesKeywords(query, f.windowIsImmersive) ||
    matchesKeywords(query, f.isFocusManagementEnabled) ||
    matchesKeywords(query, f.enablePluginUiAdditionalOptions) ||
    matchesKeywords(query, f.enablePluginUiSoundEffects) ||
    matchesKeywords(query, f.allowSeasonalEvents) ||
    matchesKeywords(query, f.themeKeywords) ||
    matchesKeywords(query, f.uiScaleKeywords) ||
    matchesKeywords(query, f.defaultFontKeywords) ||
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

  const [uiScalePercent, setUIScalePercent] = useState(
    Math.round(settings.look.globalUiScale * 100),
  );
  const [imeOpacity, setImeOpacity] = useState(settings.look.imeStateIndicatorOpacity);

  useEffect(() => {
    setUIScalePercent(Math.round(settings.look.globalUiScale * 100));
    setImeOpacity(settings.look.imeStateIndicatorOpacity);
  }, [settings.look.globalUiScale, settings.look.imeStateIndicatorOpacity]);

  const themeMatch = matchesKeywords(query, f.themeKeywords);
  const scaleMatch = matchesKeywords(query, f.uiScaleKeywords);
  const fontMatch = matchesKeywords(query, f.defaultFontKeywords);
  const legacyMatch = matchesKeywords(query, f.uiBackendKeywords);
  const hideUiMatch = matchesKeywords(query, f.hideOnUiHideKeywords);
  const cutsceneMatch = matchesKeywords(query, f.hideOnCutsceneKeywords);
  const gposeMatch = matchesKeywords(query, f.hideOnGposeKeywords);
  const windowToggles = [
    'autoExitGamepadNavigation',
    'windowIsImmersive',
    'isFocusManagementEnabled',
    'enablePluginUiAdditionalOptions',
    'enablePluginUiSoundEffects',
    'allowSeasonalEvents',
  ] as const;
  const matchingToggles = windowToggles.filter(
    (key) => (key !== 'windowIsImmersive' || settings.look.isWindows11) && matchesKeywords(query, f[key]),
  );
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
    <div className="space-y-4">
      {isSearching && <SectionHeader label={t.tabs.look} />}
      {themeMatch && <ThemeStudioSection theme={settings.theme} t={t.themeStudio} />}

      {(scaleMatch || fontMatch || legacyMatch) && (
        <SettingsGroup title={sec.lookScaleMode}>
          {scaleMatch && (
            <SliderRow
              label={
                <span className="inline-flex flex-wrap items-center gap-2">
                  <span>{f.uiScaleLabel}</span>
                  <span className="font-mono text-xs font-normal tabular-nums text-[color:var(--ui-text-muted)]">
                    ImGui {computedPx}px
                  </span>
                </span>
              }
              description={f.uiScaleDesc}
              sliderProps={{
                min: 80,
                max: 300,
                step: 5,
                inputStep: 1,
                unit: '%',
                value: uiScalePercent,
                defaultValue: 100,
                resetLabel: f.uiScaleReset,
                ariaLabel: f.uiScaleLabel,
                onValueChange: setUIScalePercent,
                onValueCommit: (next) => patchSetting({ globalUiScale: Number((next / 100).toFixed(2)) }),
              }}
            />
          )}
          {scaleMatch && (
            <div className="flex flex-wrap gap-2 px-4 py-3">
              {[0.8, 1, 14 / 12, 1.5, 2, 3].map((scale) => (
                <Button
                  key={scale}
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setUIScalePercent(Math.round(scale * 100));
                    patchSetting({ globalUiScale: scale });
                  }}
                >
                  {Math.round(scale * 100)}%
                </Button>
              ))}
            </div>
          )}
          {fontMatch && (
            <SettingRow
              label={
                <span className="inline-flex flex-wrap items-baseline gap-2">
                  <span>{f.defaultFontLabel}</span>
                  <span className="font-mono text-xs font-normal text-[color:var(--ui-text-muted)]">
                    {settings.look.defaultFontSummary || f.defaultFontFallback}
                  </span>
                </span>
              }
              description={f.defaultFontDesc}
            >
              <div className="flex shrink-0 flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void invokeSafe('hub.action.openFontSelector')}
                >
                  <Type className="size-4" />
                  <span>{f.defaultFontSelect}</span>
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void invokeSafe('hub.action.resetFont')}
                >
                  <RotateCcw className="size-4" />
                  <span>{f.defaultFontReset}</span>
                </Button>
              </div>
            </SettingRow>
          )}
          {legacyMatch && (
            <SettingRow
              label={
                <span className="inline-flex flex-wrap items-center gap-2">
                  <span>{f.uiBackendLabel}</span>
                  <InlineCode>/xlsettings webui | imgui</InlineCode>
                </span>
              }
              description={f.uiBackendDesc}
            >
              <SegmentedControl
                size="sm"
                value={settings.look.useLegacyUI ? 'imgui' : 'webui'}
                options={[
                  { value: 'webui', label: 'WebUI' },
                  { value: 'imgui', label: 'ImGui' },
                ]}
                onValueChange={(next) => patchSetting({ useLegacyUI: next === 'imgui' })}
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

      {(matchingToggles.length > 0 || multiMonMatch ||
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
              description={f.multiMonitorDesc}
              value={settings.look.multiMonitorWindows}
              onToggle={(v) => patchSetting({ multiMonitorWindows: v })}
            />
          )}
          {dockingMatch && (
            <ToggleRow
              label={f.dockingLabel}
              description={f.dockingDesc}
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
          {matchingToggles.map((key) => (
            <ToggleRow
              key={key}
              label={f[key]}
              value={settings.look[key]}
              disabled={key === 'autoExitGamepadNavigation' && !settings.look.enableGamepadNav}
              onToggle={(value) => patchSetting({ [key]: value })}
            />
          ))}
          {imeMatch && (
            <SliderRow
              label={f.imeOpacityLabel}
              description={f.imeOpacityDesc}
              sliderProps={{
                min: 0,
                max: 100,
                step: 1,
                unit: '%',
                value: Math.round(imeOpacity * 100),
                ariaLabel: f.imeOpacityLabel,
                onValueChange: (raw) => setImeOpacity(raw / 100),
                onValueCommit: (raw) => {
                  const val = raw / 100;
                  setImeOpacity(val);
                  patchSetting({ imeStateIndicatorOpacity: val });
                },
              }}
            />
          )}
        </SettingsGroup>
      )}

      {!isSearching && (
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <span className="mr-1 text-xs font-medium text-[color:var(--ui-text-muted)]">
            {sec.lookLegacyTools}:
          </span>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void invokeSafe('hub.action.openStyleEditor')}
          >
            <Palette className="size-3.5" />
            <span>{t.openStyleEditor}</span>
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void invokeSafe('hub.action.openNotificationPositioner')}
          >
            <Bell className="size-3.5" />
            <span>{t.openNotificationPos}</span>
          </Button>
        </div>
      )}
    </div>
  );
}
