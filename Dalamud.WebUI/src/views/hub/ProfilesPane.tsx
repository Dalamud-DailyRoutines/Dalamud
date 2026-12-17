import {
  Badge,
  Button,
  Input,
  ScrollArea,
  SegmentedControl,
  Select,
  Skeleton,
  Surface,
  Switch,
  TogglePill,
  Tooltip,
  cn,
} from '@dalamud-dr/ui';
import { Check, ChevronDown, Copy, CopyPlus, Download, Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { type UiMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { HubBusyState, InstalledPluginDto, ProfileDto } from './types';

interface ProfilesPaneProps {
  messages: UiMessages;
  snapshotReady: boolean;
  profilesEnabled: boolean;
  profiles: readonly ProfileDto[];
  installedPlugins: readonly InstalledPluginDto[];
  busyState: HubBusyState | undefined;
}

export function ProfilesPane({
  messages,
  snapshotReady,
  profilesEnabled,
  profiles,
  installedPlugins,
  busyState,
}: ProfilesPaneProps) {
  const t = messages.hub.profiles;
  const [newName, setNewName] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState('');
  const [importError, setImportError] = useState<string | null>(null);
  const [expandedGuid, setExpandedGuid] = useState<string | null>(null);
  const [confirmDeleteGuid, setConfirmDeleteGuid] = useState<string | null>(null);
  const [copiedGuid, setCopiedGuid] = useState<string | null>(null);

  const globalBusy = Boolean(busyState?.busy && busyState.target === null);

  if (!snapshotReady) {
    return (
      <div className="flex min-h-0 flex-1 flex-col gap-2.5 overflow-hidden">
        <Surface material="acrylic" blur={3.2} noise={0.1} className="flex shrink-0 items-center gap-2 p-2.5">
          <Skeleton className="h-8 flex-1 rounded-lg" />
          <Skeleton className="h-8 w-24 rounded-full" />
          <Skeleton className="h-8 w-20 rounded-full" />
        </Surface>
        <Surface material="gaussian" blur={3.6} className="flex min-h-0 flex-1 flex-col gap-2 overflow-hidden p-2">
          {Array.from({ length: 3 }, (_, idx) => (
            <div
              key={idx}
              className={
                'flex items-center justify-between gap-2 rounded-xl border border-[color:var(--ui-border)] ' +
                'bg-[color:var(--ui-surface-card)] px-3 py-2.5'
              }
            >
              <div className="space-y-1.5">
                <Skeleton className="h-3.5 w-36" />
                <Skeleton className="h-2.5 w-24" />
              </div>
              <Skeleton className="h-6 w-11 rounded-full" />
            </div>
          ))}
        </Surface>
      </div>
    );
  }

  if (!profilesEnabled) {
    return (
      <Surface
        material="gaussian"
        blur={3.6}
        className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center"
      >
        <h3 className="text-sm font-bold text-[color:var(--ui-text)]">{t.enableTitle}</h3>
        <p className="max-w-md text-xs leading-relaxed text-[color:var(--ui-text-muted)]">{t.enableDesc}</p>
        <Button
          variant="pillBlue"
          size="md"
          onClick={() => void invokeSafe('hub.settings.patch', { profilesEnabled: true })}
        >
          <span>{t.enableBtn}</span>
        </Button>
      </Surface>
    );
  }

  const handleImport = async () => {
    const trimmed = importText.trim();
    if (!trimmed) return;
    const res = await invokeSafe<{ ok?: boolean; error?: string | null }>('hub.profiles.import', {
      data: trimmed,
    });
    if (res?.ok) {
      setImportText('');
      setImportError(null);
      setImportOpen(false);
    } else {
      setImportError(res?.error || t.importError);
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2.5 overflow-hidden">
      <Surface material="acrylic" blur={3.2} noise={0.1} className="flex shrink-0 flex-col gap-2 p-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder={t.createPlaceholder}
            className="min-w-32 flex-1"
          />
          <Button
            variant="pillBlue"
            size="xs"
            disabled={globalBusy || !newName.trim()}
            onClick={async () => {
              const trimmed = newName.trim();
              if (!trimmed) return;
              const res = await invokeSafe('hub.profiles.create', { name: trimmed });
              if (res) setNewName('');
            }}
          >
            <Plus className="size-3" />
            <span>{t.createBtn}</span>
          </Button>
          <TogglePill
            active={importOpen}
            disabled={globalBusy}
            onClick={() => {
              setImportError(null);
              setImportOpen((v) => !v);
            }}
          >
            <Download className="size-3" />
            <span>{t.importBtn}</span>
          </TogglePill>
        </div>

        {importOpen && (
          <div className="flex flex-col gap-1.5 border-t border-[color:var(--ui-border-subtle)] pt-2">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={importText}
                onChange={(e) => {
                  setImportText(e.target.value);
                  if (importError) setImportError(null);
                }}
                placeholder={t.importPlaceholder}
                className="min-w-36 flex-1 font-mono text-[11px]"
              />
              <Button
                variant="pillBlue"
                size="xs"
                disabled={globalBusy || !importText.trim()}
                onClick={() => void handleImport()}
              >
                <Check className="size-3" />
                <span>{t.importConfirm}</span>
              </Button>
            </div>
            {importError && (
              <div className="text-[11px] text-rose-600 dark:text-rose-400">{importError}</div>
            )}
          </div>
        )}
      </Surface>

      <Surface material="gaussian" blur={3.6} className="flex min-h-0 flex-1 flex-col overflow-hidden p-2">
        <ScrollArea className="min-h-0 flex-1 space-y-1.5 pr-1">
          {profiles.map((profile) => {
            const expanded = expandedGuid === profile.guid;
            const rowBusy = Boolean(
              busyState?.busy && (busyState.target === null || busyState.target === profile.guid),
            );
            return (
              <ProfileCard
                key={profile.guid}
                profile={profile}
                installedPlugins={installedPlugins}
                t={t}
                busy={rowBusy}
                busyState={busyState}
                expanded={expanded}
                confirmingDelete={confirmDeleteGuid === profile.guid}
                copied={copiedGuid === profile.guid}
                onToggleExpand={() =>
                  setExpandedGuid((cur) => (cur === profile.guid ? null : profile.guid))
                }
                onArmDelete={() =>
                  setConfirmDeleteGuid((cur) => (cur === profile.guid ? null : profile.guid))
                }
                onExport={async () => {
                  const res = await invokeSafe<{ ok?: boolean; data?: string }>(
                    'hub.profiles.export',
                    { guid: profile.guid },
                  );
                  if (res?.ok && res.data) {
                    try {
                      await navigator.clipboard?.writeText(res.data);
                      setCopiedGuid(profile.guid);
                      window.setTimeout(() => {
                        setCopiedGuid((cur) => (cur === profile.guid ? null : cur));
                      }, 1500);
                    } catch {
                      // clipboard access denied in nested webview
                    }
                  }
                }}
              />
            );
          })}
        </ScrollArea>
      </Surface>
    </div>
  );
}

function ProfileCard({
  profile,
  installedPlugins,
  t,
  busy,
  busyState,
  expanded,
  confirmingDelete,
  copied,
  onToggleExpand,
  onArmDelete,
  onExport,
}: {
  profile: ProfileDto;
  installedPlugins: readonly InstalledPluginDto[];
  t: UiMessages['hub']['profiles'];
  busy: boolean;
  busyState: HubBusyState | undefined;
  expanded: boolean;
  confirmingDelete: boolean;
  copied: boolean;
  onToggleExpand: () => void;
  onArmDelete: () => void;
  onExport: () => void;
}) {
  const [nameDraft, setNameDraft] = useState(profile.name);
  const [selectedPluginWid, setSelectedPluginWid] = useState('');

  const policyLabel = (policy: string) => {
    if (policy === 'AlwaysEnable') return t.policyAlwaysEnable;
    if (policy === 'AlwaysDisable') return t.policyAlwaysDisable;
    return t.policyRemember;
  };

  const existingWids = new Set(profile.plugins.map((p) => p.workingId.toLowerCase()));
  const addablePlugins = installedPlugins
    .filter((p) => !existingWids.has(p.workingId.toLowerCase()))
    .sort((a, b) => a.name.localeCompare(b.name));

  const effectiveAddWid = addablePlugins.some((p) => p.workingId === selectedPluginWid)
    ? selectedPluginWid
    : (addablePlugins[0]?.workingId ?? '');

  return (
    <div className="rounded-xl border border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)] px-3 py-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          type="button"
          data-dalamud-interactive=""
          onClick={() => {
            setNameDraft(profile.name);
            onToggleExpand();
          }}
          className={
            'flex min-w-0 flex-1 cursor-pointer items-center gap-2 rounded-lg text-left ' +
            'outline-none focus-visible:ring-1 focus-visible:ring-ring'
          }
        >
          <ChevronDown
            className={cn(
              'size-3.5 shrink-0 text-[color:var(--ui-text-muted)] transition-transform duration-150',
              !expanded && '-rotate-90',
            )}
          />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="truncate text-xs font-bold text-[color:var(--ui-text)]">{profile.name}</span>
              {profile.isDefault && <Badge variant="secondary">{t.defaultBadge}</Badge>}
              <Badge variant="outline" className="text-[10px]">
                <span className="font-mono tabular-nums">{profile.pluginCount}</span>
                <span className="font-sans">{t.pluginsCount}</span>
              </Badge>
            </div>
            {!profile.isDefault && (
              <div className="text-[10.5px] text-[color:var(--ui-text-muted)]">
                {policyLabel(profile.startupPolicy)}
              </div>
            )}
          </div>
        </button>

        <div className="flex shrink-0 items-center gap-1.5">
          <Tooltip content={copied ? t.exported : t.exportBtn} side="top">
            <Button
              variant="ghost"
              size="icon"
              aria-label={t.exportBtn}
              onClick={onExport}
            >
              {copied ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
            </Button>
          </Tooltip>
          {profile.isDefault ? (
            <Tooltip content={t.defaultAlwaysActive} side="left">
              <div className="pl-1 opacity-75">
                <Switch
                  checked
                  disabled
                  aria-label={t.defaultAlwaysActive}
                  onCheckedChange={() => {}}
                />
              </div>
            </Tooltip>
          ) : (
            <>
              <Tooltip content={t.cloneBtn} side="top">
                <Button
                  variant="ghost"
                  size="icon"
                  disabled={busy}
                  aria-label={t.cloneBtn}
                  onClick={() => void invokeSafe('hub.profiles.clone', { guid: profile.guid })}
                >
                  <CopyPlus className="size-3" />
                </Button>
              </Tooltip>
              <Button
                variant={confirmingDelete ? 'destructive' : 'ghost'}
                size={confirmingDelete ? 'xs' : 'icon'}
                disabled={busy}
                aria-label={t.deleteBtn}
                onClick={() => {
                  if (!confirmingDelete) {
                    onArmDelete();
                    return;
                  }
                  void invokeSafe('hub.profiles.delete', { guid: profile.guid });
                }}
              >
                <Trash2 className="size-3" />
                {confirmingDelete && <span>{t.confirmDeleteBtn}</span>}
              </Button>
              <div className="pl-1">
                <Switch
                  checked={profile.isEnabled}
                  disabled={busy}
                  aria-label={profile.name}
                  onCheckedChange={(checked) =>
                    void invokeSafe('hub.profiles.toggle', {
                      guid: profile.guid,
                      enable: checked,
                    })
                  }
                />
              </div>
            </>
          )}
        </div>
      </div>

      {expanded && (
        <div className="mt-2.5 space-y-2.5 border-t border-[color:var(--ui-border-subtle)] pt-2.5 text-xs">
          {!profile.isDefault && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  value={nameDraft}
                  onChange={(e) => setNameDraft(e.target.value)}
                  aria-label={t.renameLabel}
                  className="h-7 min-w-32 flex-1"
                />
                <Button
                  variant="secondary"
                  size="xs"
                  disabled={busy || !nameDraft.trim() || nameDraft.trim() === profile.name}
                  onClick={() =>
                    void invokeSafe('hub.profiles.rename', {
                      guid: profile.guid,
                      name: nameDraft.trim(),
                    })
                  }
                >
                  <Check className="size-3" />
                  <span>{t.saveNameBtn}</span>
                </Button>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11px] text-[color:var(--ui-text-muted)]">
                  {t.startupPolicyLabel}
                </span>
                <SegmentedControl
                  size="xs"
                  value={profile.startupPolicy}
                  options={[
                    { value: 'RememberState', label: t.policyRemember },
                    { value: 'AlwaysEnable', label: t.policyAlwaysEnable },
                    { value: 'AlwaysDisable', label: t.policyAlwaysDisable },
                  ]}
                  onValueChange={(policy) =>
                    void invokeSafe('hub.profiles.setStartupPolicy', {
                      guid: profile.guid,
                      policy,
                    })
                  }
                />
              </div>
            </div>
          )}

          {profile.plugins.length === 0 ? (
            <div className="py-2 text-center text-[11px] text-[color:var(--ui-text-muted)]">
              {t.emptyPlugins}
            </div>
          ) : (
            <div
              className={
                'divide-y divide-[color:var(--ui-border-subtle)] rounded-lg ' +
                'border border-[color:var(--ui-border-subtle)]'
              }
            >
              {profile.plugins.map((entry) => {
                const entryBusy = Boolean(
                  busyState?.busy &&
                    (busyState.target === null || busyState.target === entry.workingId),
                );
                return (
                  <div
                    key={entry.workingId}
                    className="flex items-center justify-between gap-2 px-2.5 py-1.5"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2">
                      <span className="truncate text-[11.5px] font-medium text-[color:var(--ui-text)]">
                        {entry.name}
                      </span>
                      {!entry.isInstalled && (
                        <Badge variant="outline" className="text-[9.5px]">
                          {t.notInstalledTag}
                        </Badge>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <Switch
                        checked={entry.isEnabledInProfile}
                        disabled={entryBusy}
                        aria-label={entry.name}
                        onCheckedChange={(checked) =>
                          void invokeSafe('hub.profiles.togglePlugin', {
                            guid: profile.guid,
                            workingId: entry.workingId,
                            enable: checked,
                          })
                        }
                      />
                      {!profile.isDefault && (
                        <Tooltip content={t.removePluginBtn} side="left">
                          <Button
                            variant="ghost"
                            size="icon"
                            disabled={entryBusy}
                            aria-label={t.removePluginBtn}
                            onClick={() =>
                              void invokeSafe('hub.profiles.removePlugin', {
                                guid: profile.guid,
                                workingId: entry.workingId,
                              })
                            }
                          >
                            <Trash2 className="size-3" />
                          </Button>
                        </Tooltip>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {!profile.isDefault && addablePlugins.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <Select
                size="xs"
                value={effectiveAddWid}
                placeholder={t.addPluginPlaceholder}
                options={addablePlugins.map((p) => ({ value: p.workingId, label: p.name }))}
                onValueChange={setSelectedPluginWid}
                className="min-w-40 flex-1"
              />
              <Button
                variant="secondary"
                size="xs"
                disabled={busy || !effectiveAddWid}
                onClick={() =>
                  void invokeSafe('hub.profiles.addPlugin', {
                    guid: profile.guid,
                    workingId: effectiveAddWid,
                  })
                }
              >
                <Plus className="size-3" />
                <span>{t.addPluginBtn}</span>
              </Button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
