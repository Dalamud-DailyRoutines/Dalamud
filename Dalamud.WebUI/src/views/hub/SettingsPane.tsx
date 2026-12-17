import { Input, ScrollArea, SegmentedControl, Skeleton } from '@dalamud-dr/ui';
import { useEffect, useState } from 'react';
import { type UIMessages } from '@/i18n/messages';
import type { HubSettingsSnapshot, InstalledPluginDto } from './types';
import { DtrSettingsTab, hasDtrSearchMatch } from './settings/DtrSettingsTab';
import { ExperimentalSettingsTab, hasExperimentalSearchMatch } from './settings/ExperimentalSettingsTab';
import { GeneralSettingsTab, hasGeneralSearchMatch } from './settings/GeneralSettingsTab';
import { LookSettingsTab, hasLookSearchMatch } from './settings/LookSettingsTab';
import { PluginsSettingsTab, hasPluginsSearchMatch } from './settings/PluginsSettingsTab';

export type SettingsSubTab = 'general' | 'look' | 'plugins' | 'dtr' | 'experimental';

interface SettingsPaneProps {
  installed: readonly InstalledPluginDto[];
  messages: UIMessages;
  settings: HubSettingsSnapshot | undefined;
  initialSubTab: string;
  searchText: string;
  onSearchChange: (text: string) => void;
}

const VALID_SUB_TABS: readonly SettingsSubTab[] = [
  'general',
  'look',
  'plugins',
  'dtr',
  'experimental',
];

export function SettingsPane({
  installed,
  messages,
  settings,
  initialSubTab,
  searchText,
  onSearchChange,
}: SettingsPaneProps) {
  const t = messages.hub.settings;
  const [subTab, setSubTab] = useState<SettingsSubTab>(
    VALID_SUB_TABS.includes(initialSubTab as SettingsSubTab)
      ? (initialSubTab as SettingsSubTab)
      : 'general',
  );

  useEffect(() => {
    if (VALID_SUB_TABS.includes(initialSubTab as SettingsSubTab)) {
      setSubTab(initialSubTab as SettingsSubTab);
    }
  }, [initialSubTab]);

  if (!settings) {
    return (
      <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
        <div className="flex shrink-0 flex-col gap-2 border-b border-[color:var(--ui-border-subtle)] px-4 py-3">
          <Skeleton className="h-9 w-full rounded-lg" />
          <Skeleton className="h-7 w-80 max-w-full rounded-xl" />
        </div>
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden p-4">
          {[4, 3].map((rows, groupIdx) => (
            <div key={groupIdx} className="space-y-1.5">
              <Skeleton className="ml-1 h-3 w-24" />
              <div
                className={
                  'divide-y divide-[color:var(--ui-border-subtle)] rounded-xl border ' +
                  'border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)]'
                }
              >
                {Array.from({ length: rows }, (_, rIdx) => (
                  <div key={rIdx} className="flex items-center justify-between gap-3 px-3 py-2.5">
                    <Skeleton className="h-3.5 w-44 max-w-[60%]" />
                    <Skeleton className="h-6 w-11 rounded-full" />
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  }

  const tabs: readonly { id: SettingsSubTab; label: string }[] = [
    { id: 'general', label: t.tabs.general },
    { id: 'look', label: t.tabs.look },
    { id: 'plugins', label: t.tabs.plugins },
    { id: 'dtr', label: t.tabs.dtr },
    { id: 'experimental', label: t.tabs.experimental },
  ];

  const query = searchText.trim().toLowerCase();
  const isSearching = query.length > 0;

  const hasAnySearchMatch =
    !isSearching ||
    hasGeneralSearchMatch(messages, query) ||
    hasLookSearchMatch(messages, query) ||
    hasPluginsSearchMatch(messages, query) ||
    hasDtrSearchMatch(messages, settings, query) ||
    hasExperimentalSearchMatch(messages, query);

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div className="flex shrink-0 flex-col gap-2.5 border-b border-[color:var(--ui-border-subtle)] px-4 py-3">
        <Input
          value={searchText}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder={t.searchPlaceholder}
          className="h-9 text-sm"
        />
        {!isSearching && (
          <div className="flex flex-wrap items-center gap-1.5">
            <SegmentedControl
              size="sm"
              value={subTab}
              options={tabs.map((tab) => ({ value: tab.id, label: tab.label }))}
              onValueChange={setSubTab}
              className="max-w-full flex-wrap"
            />
          </div>
        )}
      </div>

      <ScrollArea className="min-h-0 flex-1 space-y-5 p-4 text-sm">
          {!hasAnySearchMatch ? (
            <div className="flex h-40 items-center justify-center text-sm text-[color:var(--ui-text-muted)]">
              {t.noSearchResults}
            </div>
          ) : (
            <>
              {(isSearching || subTab === 'general') && (
                <GeneralSettingsTab
                  messages={messages}
                  settings={settings}
                  query={query}
                  isSearching={isSearching}
                />
              )}
              {(isSearching || subTab === 'look') && (
                <LookSettingsTab
                  messages={messages}
                  settings={settings}
                  query={query}
                  isSearching={isSearching}
                />
              )}
              {(isSearching || subTab === 'plugins') && (
                <PluginsSettingsTab
                  installed={installed}
                  messages={messages}
                  settings={settings}
                  query={query}
                  isSearching={isSearching}
                />
              )}
              {(isSearching || subTab === 'dtr') && (
                <DtrSettingsTab
                  messages={messages}
                  settings={settings}
                  query={query}
                  isSearching={isSearching}
                />
              )}
              {(isSearching || subTab === 'experimental') && (
                <ExperimentalSettingsTab
                  messages={messages}
                  settings={settings}
                  query={query}
                  isSearching={isSearching}
                />
              )}
            </>
          )}
        </ScrollArea>
    </div>
  );
}
