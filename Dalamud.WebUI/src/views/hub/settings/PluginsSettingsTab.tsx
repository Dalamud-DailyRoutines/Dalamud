import { Badge, Button, Input, Select, Switch, Tooltip, cn } from '@dalamud-dr/ui';
import { useDalamudEvent } from '@dalamud-dr/webview/react';
import { Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { HubSettingsSnapshot, InstalledPluginDto } from '../types';
import { GroupTitle, SectionHeader, SettingRow, SettingsGroup, ToggleRow, matchesKeywords, patchSetting } from './SettingsRows';

interface PluginsSettingsTabProps {
  installed: readonly InstalledPluginDto[];
  messages: UIMessages;
  settings: HubSettingsSnapshot;
  query: string;
  isSearching: boolean;
}

export function hasPluginsSearchMatch(messages: UIMessages, query: string): boolean {
  const f = messages.hub.settings.items;
  return (
    matchesKeywords(query, [f.autoUpdateLabel, f.autoUpdateOptions, f.manualUpdateLabel, f.notifyUpdatesLabel,
      f.rulesLabel, f.ruleAlways, f.ruleNever].join(' ')) ||
    matchesKeywords(query, f.useSoilKeywords) ||
    matchesKeywords(query, f.allowTestingKeywords) ||
    matchesKeywords(query, f.periodicUpdatesKeywords) ||
    matchesKeywords(query, f.updateDisabledKeywords) ||
    matchesKeywords(query, f.reposKeywords) ||
    matchesKeywords(query, f.devPathsKeywords)
  );
}

export function PluginsSettingsTab({
  installed,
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
  const [repoError, setRepoError] = useState('');
  const [devError, setDevError] = useState('');
  useDalamudEvent<string>('hub.settings.dllSelected', (path) => {
    setNewDevPath(path);
    setDevError('');
  });

  async function mutate(command: 'repos' | 'devPaths', payload: Record<string, unknown>) {
    const setError = command === 'repos' ? setRepoError : setDevError;
    const result = await invokeSafe<{ ok: boolean; error?: string }>('hub.settings.' + command, payload);
    setError(result?.ok ? '' : result?.error ?? f.operationFailed);
    return result?.ok === true;
  }

  const [selected, setSelected] = useState('');
  const rules = settings.plugins.autoUpdatePreferences ?? [];
  const choices = installed.filter(p => !p.isDev && !rules.some(r => r.workingPluginId === p.workingId));
  const ruleOptions = [
    { value: 'AlwaysUpdate', label: f.ruleAlways },
    { value: 'NeverUpdate', label: f.ruleNever },
  ];
  const setRule = (workingPluginId: string, kind: string) =>
    patchSetting({ pluginAutoUpdatePreference: { workingPluginId, kind } });
  const behaviorMatch = matchesKeywords(query, f.autoUpdateLabel + ' ' + f.autoUpdateOptions);
  const manualMatch = matchesKeywords(query, f.manualUpdateLabel);
  const notifyMatch = matchesKeywords(query, f.notifyUpdatesLabel);
  const rulesMatch = matchesKeywords(query, [f.rulesLabel, f.ruleAlways, f.ruleNever].join(' '));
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

      {(soilMatch || testBuildMatch || periodicMatch || updateDisabledMatch || behaviorMatch || manualMatch || notifyMatch) && (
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
          {behaviorMatch && (
            <SettingRow label={f.autoUpdateLabel}>
              <Select
                size="sm"
                align="end"
                value={settings.plugins.autoUpdateBehavior}
                options={['None', 'OnlyNotify', 'UpdateAll'].map((value, index) => ({
                  label: f.autoUpdateOptions.split('|')[index], value,
                }))}
                onValueChange={(autoUpdateBehavior) => patchSetting({ autoUpdateBehavior })}
              />
            </SettingRow>
          )}
          {manualMatch && (
            <ToggleRow
              label={f.manualUpdateLabel}
              value={settings.plugins.updateDisabledPluginsOnManualUpdate}
              onToggle={(updateDisabledPluginsOnManualUpdate) => patchSetting({ updateDisabledPluginsOnManualUpdate })}
            />
          )}
          {notifyMatch && (
            <ToggleRow
              label={f.notifyUpdatesLabel}
              value={settings.plugins.sendUpdateNotificationToChat}
              onToggle={(sendUpdateNotificationToChat) => patchSetting({ sendUpdateNotificationToChat })}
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

      {rulesMatch && (
        <SettingsGroup title={f.rulesLabel}>
          {rules.map(({ workingPluginId, kind }) => {
            const plugin = installed.find(p => p.workingId === workingPluginId && !p.isDev);
            return (
              <SettingRow key={workingPluginId} label={plugin?.name ?? workingPluginId}>
                <div className="flex items-center gap-2">
                  <Select
                    size="sm" align="end" value={kind} options={ruleOptions} disabled={!plugin}
                    onValueChange={(value) => setRule(workingPluginId, value)}
                  />
                  <Button variant="ghost" size="icon" aria-label={f.ruleRemove}
                    onClick={() => setRule(workingPluginId, 'remove')}>
                    <Trash2 className="size-3.5" />
                  </Button>
                </div>
              </SettingRow>
            );
          })}
          <SettingRow label={f.ruleAdd} description={f.rulesDesc}>
            <div className="flex flex-wrap items-center gap-2">
              <Select
                size="sm" align="end" value={selected} placeholder={f.ruleSelect} className="max-w-56"
                options={choices.map(p => ({ value: p.workingId, label: p.name }))}
                onValueChange={setSelected}
              />
              <Button size="sm" variant="pillBlue" disabled={!choices.some(p => p.workingId === selected)}
                onClick={() => { setRule(selected, 'AlwaysUpdate'); setSelected(''); }}>
                {t.addBtn}
              </Button>
            </div>
          </SettingRow>
        </SettingsGroup>
      )}

      {reposMatch && (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <GroupTitle title={sec.pluginsRepos} />
            <Button size="sm" variant="outline" onClick={() => void mutate('repos', { action: 'presets' })}>
              {f.presetRepos}
            </Button>
          </div>
          {repoError && <p role="alert" className="px-3 text-sm text-rose-500">{repoError}</p>}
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
                  const res = await mutate('repos', {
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
                    <LocationEditor value={r.url} editable={r.isThirdParty} messages={messages}
                      save={(replacement) => mutate('repos', { action: 'edit', url: r.url, replacement })} />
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
                              void mutate('repos', { action: 'retry', url: r.url })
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
                          void mutate('repos', {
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
                              void mutate('repos', { action: 'remove', url: r.url })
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
          {devError && <p role="alert" className="px-3 text-sm text-rose-500">{devError}</p>}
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
              <Button variant="outline" size="sm" onClick={() => void invokeSafe('hub.settings.chooseDll')}>
                {f.selectDll}
              </Button>
              <Button
                variant="pillBlue"
                size="sm"
                onClick={async () => {
                  const trimmed = newDevPath.trim();
                  if (!trimmed) return;
                  const res = await mutate('devPaths', {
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
                    <LocationEditor value={d.path} editable messages={messages}
                      save={(replacement) => mutate('devPaths', { action: 'edit', path: d.path, replacement })} />
                    <div className="flex shrink-0 items-center gap-2">
                      <Switch
                        checked={d.isEnabled}
                        aria-label={d.path}
                        onCheckedChange={(checked) =>
                          void mutate('devPaths', {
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
                            void mutate('devPaths', {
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

function LocationEditor({ value, editable, messages, save }: {
  value: string;
  editable: boolean;
  messages: UIMessages;
  save: (replacement: string) => Promise<boolean>;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const t = messages.hub.settings;
  if (draft === null) {
    return (
      <div className="flex min-w-0 flex-1 items-center gap-1">
        <span className="truncate font-mono text-xs" title={value}>{value}</span>
        {editable && (
          <Button size="icon" variant="ghost" className="size-8 shrink-0" aria-label={t.items.edit}
            onClick={() => setDraft(value)}>
            <Pencil className="size-3.5" />
          </Button>
        )}
      </div>
    );
  }

  return (
    <form className="flex min-w-0 flex-1 flex-wrap gap-1" onSubmit={async (e) => {
      e.preventDefault();
      if (await save(draft.trim())) setDraft(null);
    }}>
      <Input autoFocus aria-label={t.items.edit} className="min-w-32 flex-1 text-sm" value={draft}
        onChange={e => setDraft(e.target.value)} />
      <Button type="submit" size="sm" variant="pillBlue" disabled={!draft.trim()}>{t.saveBtn}</Button>
      <Button type="button" size="sm" variant="ghost" onClick={() => setDraft(null)}>{t.items.cancel}</Button>
    </form>
  );
}
