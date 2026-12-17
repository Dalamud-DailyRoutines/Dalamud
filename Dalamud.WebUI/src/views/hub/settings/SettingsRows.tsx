import { type SelectOption, Switch } from '@dalamud-dr/ui';
import { type ReactNode } from 'react';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';

const CHAT_COMMON = new Set([
  'None',
  'Debug',
  'Urgent',
  'Notice',
  'Echo',
  'SystemMessage',
  'SystemError',
  'ErrorMessage',
]);

const CHAT_SOCIAL = new Set([
  'Say',
  'Yell',
  'Shout',
  'TellIncoming',
  'TellOutgoing',
  'Party',
  'CrossParty',
  'Alliance',
  'FreeCompany',
  'NoviceNetwork',
  'PvPTeam',
  'CustomEmote',
  'StandardEmote',
]);

const CHAT_COMBAT = new Set([
  'Damage',
  'Miss',
  'Action',
  'Healing',
  'GainBuff',
  'GainDebuff',
  'LoseBuff',
  'LoseDebuff',
  'Item',
  'LootNotice',
  'LootRoll',
  'Progress',
  'Crafting',
  'Gathering',
]);

function classifyChatType(
  name: string,
  groups: UIMessages['hub']['settings']['chatGroups'],
): { order: number; group: string } {
  if (CHAT_COMMON.has(name)) return { order: 0, group: groups.common };
  if (CHAT_SOCIAL.has(name)) return { order: 1, group: groups.social };
  if (name.startsWith('Ls') || name.startsWith('CrossLinkShell')) {
    return { order: 2, group: groups.linkshells };
  }
  if (CHAT_COMBAT.has(name)) return { order: 3, group: groups.combat };
  if (name.startsWith('Gm')) return { order: 5, group: 'GM' };
  return { order: 4, group: groups.system };
}

export function buildGroupedChatOptions(
  raw: readonly string[],
  groups: UIMessages['hub']['settings']['chatGroups'],
): SelectOption[] {
  return [...raw]
    .map((name) => {
      const cat = classifyChatType(name, groups);
      return { value: name, label: name, group: cat.group, order: cat.order };
    })
    .sort((a, b) => (a.order !== b.order ? a.order - b.order : 0))
    .map(({ value, label, group }) => ({ value, label, group }));
}

export function matchesKeywords(query: string, keywords: string): boolean {
  if (!query) return true;
  return keywords.toLowerCase().includes(query);
}

export function patchSetting(values: Record<string, unknown>) {
  void invokeSafe('hub.settings.patch', values);
}

export function patchTheme(values: Record<string, unknown>) {
  void invokeSafe('hub.theme.update', values);
}

export function SectionHeader({ label }: { label: string }) {
  return (
    <div className="pt-1 text-[11px] font-bold tracking-wide text-[color:var(--ui-accent)] uppercase">
      {label}
    </div>
  );
}

export function GroupTitle({ title }: { title: string }) {
  return (
    <div className="px-1 text-[10.5px] font-semibold tracking-wide text-[color:var(--ui-text-muted)] uppercase">
      {title}
    </div>
  );
}

export function SettingsGroup({ title, children }: { title?: string; children: ReactNode }) {
  return (
    <div className="space-y-1.5">
      {title && <GroupTitle title={title} />}
      <div
        className={
          'divide-y divide-[color:var(--ui-border-subtle)] overflow-hidden rounded-xl ' +
          'border border-[color:var(--ui-border)] bg-[color:var(--ui-surface-card)]'
        }
      >
        {children}
      </div>
    </div>
  );
}

export function ToggleRow({
  label,
  ariaLabel,
  value,
  onToggle,
}: {
  label: ReactNode;
  ariaLabel?: string;
  value: boolean;
  onToggle: (next: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3 px-3 py-2">
      <span className="text-[color:var(--ui-text)]">{label}</span>
      <Switch
        checked={value}
        aria-label={ariaLabel ?? (typeof label === 'string' ? label : undefined)}
        onCheckedChange={onToggle}
      />
    </div>
  );
}

export function SettingRow({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
      <span className="text-[color:var(--ui-text)]">{label}</span>
      {children}
    </div>
  );
}
