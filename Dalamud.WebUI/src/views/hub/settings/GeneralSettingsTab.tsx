import { SegmentedControl, Select } from '@dalamud-dr/ui';
import { type UiMessages } from '@/i18n/messages';
import type { HubSettingsSnapshot } from '../types';
import {
  SectionHeader,
  SettingRow,
  SettingsGroup,
  ToggleRow,
  buildGroupedChatOptions,
  matchesKeywords,
  patchSetting,
} from './SettingsRows';

interface GeneralSettingsTabProps {
  messages: UiMessages;
  settings: HubSettingsSnapshot;
  query: string;
  isSearching: boolean;
}

export function hasGeneralSearchMatch(messages: UiMessages, query: string): boolean {
  const f = messages.hub.settings.items;
  return (
    matchesKeywords(query, f.languageKeywords) ||
    matchesKeywords(query, f.chatChannelKeywords) ||
    matchesKeywords(query, f.waitForPluginsKeywords) ||
    matchesKeywords(query, f.welcomeMsgKeywords) ||
    matchesKeywords(query, f.systemMenuKeywords) ||
    matchesKeywords(query, f.dutyFlashKeywords) ||
    matchesKeywords(query, f.dutyChatKeywords) ||
    matchesKeywords(query, f.marketUploadKeywords)
  );
}

export function GeneralSettingsTab({
  messages,
  settings,
  query,
  isSearching,
}: GeneralSettingsTabProps) {
  const t = messages.hub.settings;
  const sec = t.sections;
  const f = t.items;

  const langMatch = matchesKeywords(query, f.languageKeywords);
  const chatMatch = matchesKeywords(query, f.chatChannelKeywords);
  const waitMatch = matchesKeywords(query, f.waitForPluginsKeywords);
  const welcomeMatch = matchesKeywords(query, f.welcomeMsgKeywords);
  const sysMenuMatch = matchesKeywords(query, f.systemMenuKeywords);
  const flashMatch = matchesKeywords(query, f.dutyFlashKeywords);
  const dutyChatMatch = matchesKeywords(query, f.dutyChatKeywords);
  const mbMatch = matchesKeywords(query, f.marketUploadKeywords);

  if (isSearching && !hasGeneralSearchMatch(messages, query)) {
    return null;
  }

  const langOptions = ['default', ...settings.general.availableLanguages].map((opt) => ({
    value: opt,
    label: opt === 'default' ? t.languageDefault : opt.toUpperCase(),
  }));
  const chatOptions = buildGroupedChatOptions(settings.general.availableChatTypes, t.chatGroups);

  return (
    <div className="space-y-3">
      {isSearching && <SectionHeader label={t.tabs.general} />}

      {(langMatch || chatMatch) && (
        <SettingsGroup title={sec.generalLangChat}>
          {langMatch && (
            <SettingRow label={f.languageLabel}>
              <SegmentedControl
                size="xs"
                value={settings.general.language || 'default'}
                options={langOptions}
                onValueChange={(val) => patchSetting({ language: val === 'default' ? '' : val })}
              />
            </SettingRow>
          )}
          {chatMatch && (
            <SettingRow label={f.chatChannelLabel}>
              <Select
                size="xs"
                align="end"
                value={settings.general.generalChatType}
                options={chatOptions}
                onValueChange={(val) => patchSetting({ generalChatType: val })}
                className="min-w-40 max-w-60"
              />
            </SettingRow>
          )}
        </SettingsGroup>
      )}

      {(waitMatch || welcomeMatch || sysMenuMatch) && (
        <SettingsGroup title={sec.generalStartup}>
          {waitMatch && (
            <ToggleRow
              label={f.waitForPluginsLabel}
              value={settings.general.waitForPluginsOnLoad}
              onToggle={(v) => patchSetting({ waitForPluginsOnLoad: v })}
            />
          )}
          {welcomeMatch && (
            <ToggleRow
              label={f.welcomeMsgLabel}
              value={settings.general.printDalamudWelcomeMsg}
              onToggle={(v) => patchSetting({ printDalamudWelcomeMsg: v })}
            />
          )}
          {sysMenuMatch && (
            <ToggleRow
              label={f.systemMenuLabel}
              value={settings.general.doButtonsSystemMenu}
              onToggle={(v) => patchSetting({ doButtonsSystemMenu: v })}
            />
          )}
        </SettingsGroup>
      )}

      {(flashMatch || dutyChatMatch || mbMatch) && (
        <SettingsGroup title={sec.generalDutyMarket}>
          {flashMatch && (
            <ToggleRow
              label={f.dutyFlashLabel}
              value={settings.general.dutyFinderTaskbarFlash}
              onToggle={(v) => patchSetting({ dutyFinderTaskbarFlash: v })}
            />
          )}
          {dutyChatMatch && (
            <ToggleRow
              label={f.dutyChatLabel}
              value={settings.general.dutyFinderChatMessage}
              onToggle={(v) => patchSetting({ dutyFinderChatMessage: v })}
            />
          )}
          {mbMatch && (
            <ToggleRow
              label={f.marketUploadLabel}
              value={settings.general.isMbCollect}
              onToggle={(v) => patchSetting({ isMbCollect: v })}
            />
          )}
        </SettingsGroup>
      )}
    </div>
  );
}
