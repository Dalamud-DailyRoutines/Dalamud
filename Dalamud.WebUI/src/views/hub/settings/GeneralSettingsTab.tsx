import { Select } from '@dalamud-dr/ui';
import { type UIMessages } from '@/i18n/messages';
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
  messages: UIMessages;
  settings: HubSettingsSnapshot;
  query: string;
  isSearching: boolean;
}

export function hasGeneralSearchMatch(messages: UIMessages, query: string): boolean {
  const f = messages.hub.settings.items;
  return (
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

  const chatOptions = buildGroupedChatOptions(settings.general.availableChatTypes, t.chatGroups);

  return (
    <div className="space-y-4">
      {isSearching && <SectionHeader label={t.tabs.general} />}

      {chatMatch && (
        <SettingsGroup title={sec.generalLangChat}>
          <SettingRow label={f.chatChannelLabel} description={f.chatChannelDesc}>
            <Select
              size="sm"
              align="end"
              value={settings.general.generalChatType}
              options={chatOptions}
              onValueChange={(val) => patchSetting({ generalChatType: val })}
              className="min-w-44 max-w-64"
            />
          </SettingRow>
        </SettingsGroup>
      )}

      {(waitMatch || welcomeMatch || sysMenuMatch) && (
        <SettingsGroup title={sec.generalStartup}>
          {waitMatch && (
            <ToggleRow
              label={f.waitForPluginsLabel}
              description={f.waitForPluginsDesc}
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
              description={f.marketUploadDesc}
              value={settings.general.isMbCollect}
              onToggle={(v) => patchSetting({ isMbCollect: v })}
            />
          )}
        </SettingsGroup>
      )}
    </div>
  );
}
