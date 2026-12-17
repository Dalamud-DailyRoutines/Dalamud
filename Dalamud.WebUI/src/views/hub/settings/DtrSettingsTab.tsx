import { Button, Switch, Tooltip } from '@dalamud-dr/ui';
import { ArrowDown, ArrowUp } from 'lucide-react';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { HubSettingsSnapshot } from '../types';
import { SectionHeader, SettingsGroup, ToggleRow, matchesKeywords, patchSetting } from './SettingsRows';

interface DtrSettingsTabProps {
  messages: UIMessages;
  settings: HubSettingsSnapshot;
  query: string;
  isSearching: boolean;
}

export function hasDtrSearchMatch(
  messages: UIMessages,
  settings: HubSettingsSnapshot,
  query: string,
): boolean {
  const f = messages.hub.settings.items;
  if (matchesKeywords(query, f.dtrSwapKeywords)) {
    return true;
  }
  return settings.dtr.entries.some((entry) => entry.title.toLowerCase().includes(query));
}

export function DtrSettingsTab({
  messages,
  settings,
  query,
  isSearching,
}: DtrSettingsTabProps) {
  const t = messages.hub.settings;
  const f = t.items;

  const swapMatch = matchesKeywords(query, f.dtrSwapKeywords);
  const filteredEntries = query
    ? settings.dtr.entries.filter((entry) => entry.title.toLowerCase().includes(query))
    : settings.dtr.entries;

  if (isSearching && !swapMatch && filteredEntries.length === 0) {
    return null;
  }

  return (
    <div className="space-y-3">
      {isSearching && <SectionHeader label={t.tabs.dtr} />}
      {swapMatch && (
        <SettingsGroup>
          <ToggleRow
            label={f.dtrSwapLabel}
            value={settings.dtr.swapDirection}
            onToggle={(v) => patchSetting({ dtrSwapDirection: v })}
          />
        </SettingsGroup>
      )}
      {filteredEntries.length > 0 && (
        <div
          className={
            'divide-y divide-[color:var(--ui-border-subtle)] overflow-hidden rounded-xl ' +
            'border border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)]'
          }
        >
          {filteredEntries.map((entry, idx) => (
            <div key={entry.title} className="flex items-center justify-between gap-2 px-3 py-1.5">
              <span className="min-w-0 flex-1 truncate text-[color:var(--ui-text)]">{entry.title}</span>
              <Tooltip content={t.moveUp} side="top">
                <Button
                  variant="ghost"
                  size="icon"
                  disabled={Boolean(query) || idx === 0}
                  aria-label={`${t.moveUp}: ${entry.title}`}
                  onClick={() =>
                    void invokeSafe('hub.settings.dtr', { action: 'moveUp', title: entry.title })
                  }
                >
                  <ArrowUp className="size-3" />
                </Button>
              </Tooltip>
              <Tooltip content={t.moveDown} side="top">
                <Button
                  variant="ghost"
                  size="icon"
                  disabled={Boolean(query) || idx === filteredEntries.length - 1}
                  aria-label={`${t.moveDown}: ${entry.title}`}
                  onClick={() =>
                    void invokeSafe('hub.settings.dtr', { action: 'moveDown', title: entry.title })
                  }
                >
                  <ArrowDown className="size-3" />
                </Button>
              </Tooltip>
              <Switch
                checked={entry.visible}
                aria-label={entry.title}
                onCheckedChange={(checked) =>
                  void invokeSafe('hub.settings.dtr', {
                    action: 'toggle',
                    title: entry.title,
                    visible: checked,
                  })
                }
              />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
