import { Button, Switch, Tooltip } from '@dalamud-dr/ui';
import { useEffect, useState } from 'react';
import { ArrowDown, ArrowUp } from 'lucide-react';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { HubSettingsSnapshot } from '../types';
import { SectionHeader, SettingsGroup, SliderRow, ToggleRow, matchesKeywords, patchSetting } from './SettingsRows';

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
  if (matchesKeywords(query, f.dtrSwapKeywords) || matchesKeywords(query, f.dtrSpacingKeywords)) {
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

  const [spacing, setSpacing] = useState(settings.dtr.spacing);
  useEffect(() => setSpacing(settings.dtr.spacing), [settings.dtr.spacing]);
  const spacingMatch = matchesKeywords(query, f.dtrSpacingKeywords);
  const swapMatch = matchesKeywords(query, f.dtrSwapKeywords);
  const filteredEntries = query
    ? settings.dtr.entries.filter((entry) => entry.title.toLowerCase().includes(query))
    : settings.dtr.entries;

  if (isSearching && !spacingMatch && !swapMatch && filteredEntries.length === 0) {
    return null;
  }

  return (
    <div className="space-y-4">
      {isSearching && <SectionHeader label={t.tabs.dtr} />}
      {!isSearching && (
        <p className="px-1 text-xs leading-relaxed text-[color:var(--ui-text-muted)]">{t.dtrDesc}</p>
      )}
      {spacingMatch && (
        <SettingsGroup>
          <SliderRow
            label={f.dtrSpacingLabel}
            sliderProps={{
              min: 0, max: 40, step: 1, value: spacing, ariaLabel: f.dtrSpacingLabel,
              onValueChange: setSpacing,
              onValueCommit: (dtrSpacing) => patchSetting({ dtrSpacing }),
            }}
          />
        </SettingsGroup>
      )}
      {swapMatch && (
        <SettingsGroup>
          <ToggleRow
            label={f.dtrSwapLabel}
            description={f.dtrSwapDesc}
            value={settings.dtr.swapDirection}
            onToggle={(v) => patchSetting({ dtrSwapDirection: v })}
          />
        </SettingsGroup>
      )}
      {filteredEntries.length > 0 ? (
        <div
          className={
            'divide-y divide-[color:var(--ui-border-subtle)] overflow-hidden rounded-xl ' +
            'border border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)]'
          }
        >
          {filteredEntries.map((entry, idx) => (
            <div key={entry.title} className="flex items-center justify-between gap-2 px-4 py-2.5">
              <span className="min-w-0 flex-1 truncate text-sm font-medium text-[color:var(--ui-text)]">
                {entry.title}
              </span>
              <Tooltip content={t.moveUp} side="top">
                <Button
                  variant="ghost"
                  size="icon"
                  disabled={Boolean(query) || idx === 0}
                  aria-label={`${t.moveUp}: ${entry.title}`}
                  className="h-8 w-8"
                  onClick={() =>
                    void invokeSafe('hub.settings.dtr', { action: 'moveUp', title: entry.title })
                  }
                >
                  <ArrowUp className="size-3.5" />
                </Button>
              </Tooltip>
              <Tooltip content={t.moveDown} side="top">
                <Button
                  variant="ghost"
                  size="icon"
                  disabled={Boolean(query) || idx === filteredEntries.length - 1}
                  aria-label={`${t.moveDown}: ${entry.title}`}
                  className="h-8 w-8"
                  onClick={() =>
                    void invokeSafe('hub.settings.dtr', { action: 'moveDown', title: entry.title })
                  }
                >
                  <ArrowDown className="size-3.5" />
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
      ) : (
        !isSearching && (
          <div className="rounded-xl border border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)] px-4 py-6 text-center text-xs text-[color:var(--ui-text-muted)]">
            {t.dtrEmpty}
          </div>
        )
      )}
    </div>
  );
}
