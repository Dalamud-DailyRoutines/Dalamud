import { Badge, Button, Input, Switch, Tooltip, cn } from '@dalamud-dr/ui';
import { Plus, RefreshCw, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { HubSettingsSnapshot } from '../types';
import { GroupTitle, SectionHeader, SettingsGroup, ToggleRow, matchesKeywords, patchSetting } from './SettingsRows';

interface PluginsSettingsTabProps {
  messages: UIMessages;
  settings: HubSettingsSnapshot;
  query: string;
  isSearching: boolean;
}

export function hasPluginsSearchMatch(messages: UIMessages, query: string): boolean {
  const f = messages.hub.settings.items;
  return (
    matchesKeywords(query, f.useSoilKeywords) ||
    matchesKeywords(query, f.allowTestingKeywords) ||
    matchesKeywords(query, f.periodicUpdatesKeywords) ||
    matchesKeywords(query, f.updateDisabledKeywords) ||
    matchesKeywords(query, f.reposKeywords) ||
    matchesKeywords(query, f.devPathsKeywords)
  );
}

export function PluginsSettingsTab({
  messages,
  settings,
  query,
  isSearching,
}: PluginsSettingsTabProps) {
  const t = messages.hub.settings;
  const sec = t.sections;
  const f = t.items;
  const [newRepoUrl, setNewRepoUrl] = useState('');
  const [newDevPath, setNewDevPath] = useState('');

  const soilMatch = matchesKeywords(query, f.useSoilKeywords);
  const testBuildMatch = matchesKeywords(query, f.allowTestingKeywords);
  const periodicMatch = matchesKeywords(query, f.periodicUpdatesKeywords);
  const updateDisabledMatch = matchesKeywords(query, f.updateDisabledKeywords);
  const reposMatch = matchesKeywords(query, f.reposKeywords);
  const devPathsMatch = matchesKeywords(query, f.devPathsKeywords);

  if (isSearching && !hasPluginsSearchMatch(messages, query)) {
    return null;
  }

  const resolveRepoStateLabel = (state: string) => {
    if (state === 'Success') return t.repoStateSuccess;
    if (state === 'Fail') return t.repoStateFail;
    if (state === 'Loading') return t.repoStateLoading;
    return state;
  };

  return (
    <div className="space-y-4">
      {isSearching && <SectionHeader label={t.tabs.plugins} />}

      {(soilMatch || testBuildMatch || periodicMatch || updateDisabledMatch) && (
        <SettingsGroup title={sec.pluginsUpdates}>
          {soilMatch && (
            <ToggleRow
              label={f.useSoilLabel}
              description={f.useSoilDesc}
              value={settings.plugins.useSoilPluginManager}
              onToggle={(v) => patchSetting({ useSoilPluginManager: v })}
            />
          )}
          {testBuildMatch && (
            <ToggleRow
              label={f.allowTestingLabel}
              description={f.allowTestingDesc}
              value={settings.plugins.doPluginTest}
              onToggle={(v) => patchSetting({ doPluginTest: v })}
            />
          )}
          {periodicMatch && (
            <ToggleRow
              label={f.periodicUpdatesLabel}
              value={settings.plugins.checkPeriodicallyForUpdates}
              onToggle={(v) => patchSetting({ checkPeriodicallyForUpdates: v })}
            />
          )}
          {updateDisabledMatch && (
            <ToggleRow
              label={f.updateDisabledLabel}
              value={settings.plugins.updateDisabledPlugins}
              onToggle={(v) => patchSetting({ updateDisabledPlugins: v })}
            />
          )}
        </SettingsGroup>
      )}

      {reposMatch && (
        <div className="space-y-2">
          <GroupTitle title={sec.pluginsRepos} />
          <div
            className={
              'overflow-hidden rounded-xl border border-[color:var(--ui-border)] ' +
              'bg-[color:var(--ui-surface-card)]'
            }
          >
            <div className="flex flex-wrap gap-2 border-b border-[color:var(--ui-border-subtle)] p-3">
              <Input
                value={newRepoUrl}
                onChange={(e) => setNewRepoUrl(e.target.value)}
                placeholder={t.addRepoPlaceholder}
                className="h-9 min-w-40 flex-1 text-sm"
              />
              <Button
                variant="pillBlue"
                size="sm"
                onClick={async () => {
                  const trimmed = newRepoUrl.trim();
                  if (!trimmed) return;
                  const res = await invokeSafe('hub.settings.repos', {
                    action: 'add',
                    url: trimmed,
                  });
                  if (res) setNewRepoUrl('');
                }}
              >
                <Plus className="size-3.5" />
                <span>{t.addBtn}</span>
              </Button>
            </div>
            <div className="divide-y divide-[color:var(--ui-border-subtle)]">
              {settings.plugins.repos.map((r) => {
                const isFail = r.isEnabled && r.state === 'Fail';
                const isDisabled = !r.isEnabled;
                return (
                  <div
                    key={r.url}
                    className={cn(
                      'flex items-center justify-between gap-3 px-4 py-2.5 transition-colors',
                      'hover:bg-[color:var(--ui-surface-card-hover)]',
                      isDisabled && 'opacity-55',
                      isFail && 'opacity-80',
                    )}
                  >
                    <span className="min-w-0 flex-1 truncate font-mono text-xs text-[color:var(--ui-text)]">
                      {r.url}
                    </span>
                    <div className="flex shrink-0 items-center gap-2">
                      {r.enabledPluginCount > 0 && (
                        <Badge
                          variant="secondary"
                          className="inline-flex items-center gap-1 text-xs"
                        >
                          <span className="font-mono tabular-nums">{r.enabledPluginCount}</span>
                          <span className="font-sans">{t.reposActive}</span>
                        </Badge>
                      )}
                      {r.state === 'Success' && r.availablePluginCount > 0 && (
                        <span
                          className={
                            'hidden items-center gap-1 text-xs ' +
                            'text-[color:var(--ui-text-muted)] sm:inline-flex'
                          }
                        >
                          <span className="font-mono tabular-nums">{r.availablePluginCount}</span>
                          <span className="font-sans">{t.reposAvailable}</span>
                        </span>
                      )}
                      {r.isEnabled && (
                        <Badge variant={isFail ? 'destructive' : 'outline'} className="text-xs">
                          {resolveRepoStateLabel(r.state)}
                        </Badge>
                      )}
                      {isFail && (
                        <Tooltip content={t.retryRepo} side="top">
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={t.retryRepo}
                            className="h-8 w-8"
                            onClick={() =>
                              void invokeSafe('hub.settings.repos', { action: 'retry', url: r.url })
                            }
                          >
                            <RefreshCw className="size-3.5" />
                          </Button>
                        </Tooltip>
                      )}
                      <Switch
                        checked={r.isEnabled}
                        aria-label={r.url}
                        onCheckedChange={(checked) =>
                          void invokeSafe('hub.settings.repos', {
                            action: 'toggle',
                            url: r.url,
                            isEnabled: checked,
                          })
                        }
                      />
                      {r.isThirdParty && (
                        <Tooltip content={t.removeRepo} side="left">
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={t.removeRepo}
                            className="h-8 w-8"
                            onClick={() =>
                              void invokeSafe('hub.settings.repos', { action: 'remove', url: r.url })
                            }
                          >
                            <Trash2 className="size-3.5" />
                          </Button>
                        </Tooltip>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {devPathsMatch && (
        <div className="space-y-2">
          <GroupTitle title={sec.pluginsDev} />
          <div
            className={
              'overflow-hidden rounded-xl border border-[color:var(--ui-border)] ' +
              'bg-[color:var(--ui-surface-card)]'
            }
          >
            <div className="flex flex-wrap gap-2 border-b border-[color:var(--ui-border-subtle)] p-3">
              <Input
                value={newDevPath}
                onChange={(e) => setNewDevPath(e.target.value)}
                placeholder={t.addDevPathPlaceholder}
                className="h-9 min-w-40 flex-1 text-sm"
              />
              <Button
                variant="pillBlue"
                size="sm"
                onClick={async () => {
                  const trimmed = newDevPath.trim();
                  if (!trimmed) return;
                  const res = await invokeSafe('hub.settings.devPaths', {
                    action: 'add',
                    path: trimmed,
                  });
                  if (res) setNewDevPath('');
                }}
              >
                <Plus className="size-3.5" />
                <span>{t.addBtn}</span>
              </Button>
            </div>
            {settings.plugins.devLocations.length > 0 && (
              <div className="divide-y divide-[color:var(--ui-border-subtle)]">
                {settings.plugins.devLocations.map((d) => (
                  <div
                    key={d.path}
                    className={
                      'flex items-center justify-between gap-3 px-4 py-2.5 transition-colors ' +
                      'hover:bg-[color:var(--ui-surface-card-hover)]'
                    }
                  >
                    <span className="min-w-0 flex-1 truncate font-mono text-xs text-[color:var(--ui-text)]">
                      {d.path}
                    </span>
                    <div className="flex shrink-0 items-center gap-2">
                      <Switch
                        checked={d.isEnabled}
                        aria-label={d.path}
                        onCheckedChange={(checked) =>
                          void invokeSafe('hub.settings.devPaths', {
                            action: 'toggle',
                            path: d.path,
                            isEnabled: checked,
                          })
                        }
                      />
                      <Tooltip content={t.removeDevPath} side="left">
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={t.removeDevPath}
                          className="h-8 w-8"
                          onClick={() =>
                            void invokeSafe('hub.settings.devPaths', {
                              action: 'remove',
                              path: d.path,
                            })
                          }
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </Tooltip>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {!isSearching && (
        <Button
          variant="outline"
          size="sm"
          onClick={() => void invokeSafe('hub.action.clearHiddenPlugins')}
        >
          <span>{t.clearHidden}</span>
        </Button>
      )}
    </div>
  );
}
