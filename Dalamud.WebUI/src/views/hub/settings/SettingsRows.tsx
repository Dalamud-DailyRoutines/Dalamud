import { type SelectOption, Switch } from '@dalamud-dr/ui';
import { type ReactNode, useEffect, useState } from 'react';
import { NumericSlider, type NumericSliderProps } from '@/components/NumericSlider';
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
    <div className="pt-1 text-base font-bold text-[color:var(--ui-accent)]">
      {label}
    </div>
  );
}

export function GroupTitle({ title }: { title: string }) {
  return (
    <div className="px-1 text-sm font-semibold text-[color:var(--ui-text)]/80">
      {title}
    </div>
  );
}

export function SettingsGroup({ title, children }: { title?: string; children: ReactNode }) {
  return (
    <div className="space-y-2">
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
  description,
  ariaLabel,
  value,
  onToggle,
  disabled,
}: {
  label: ReactNode;
  description?: ReactNode;
  ariaLabel?: string;
  value: boolean;
  onToggle: (next: boolean) => void;
  disabled?: boolean;
}) {
  // The host applies patches on the next framework tick. A second click before
  // the snapshot arrives must toggle the displayed value, not send the first patch again.
  const [pending, setPending] = useState<boolean | null>(null);
  useEffect(() => {
    if (pending === null) return;
    if (pending === value) {
      setPending(null);
      return;
    }
    const timer = window.setTimeout(() => setPending(null), 1000);
    return () => window.clearTimeout(timer);
  }, [pending, value]);

  return (
    <div className="flex items-center justify-between gap-4 px-4 py-3">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="text-base font-semibold leading-snug text-[color:var(--ui-text)]">{label}</div>
        {description && (
          <div className="text-sm leading-snug text-[color:var(--ui-text)]/78">{description}</div>
        )}
      </div>
      <Switch
        disabled={disabled}
        checked={pending ?? value}
        aria-label={ariaLabel ?? (typeof label === 'string' ? label : undefined)}
        onCheckedChange={(next) => {
          setPending(next);
          onToggle(next);
        }}
      />
    </div>
  );
}

export function SettingRow({
  label,
  description,
  children,
}: {
  label: ReactNode;
  description?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="text-base font-semibold leading-snug text-[color:var(--ui-text)]">{label}</div>
        {description && (
          <div className="text-sm leading-snug text-[color:var(--ui-text)]/78">{description}</div>
        )}
      </div>
      {children}
    </div>
  );
}

export function SliderRow({
  label,
  description,
  sliderProps,
}: {
  label: ReactNode;
  description?: ReactNode;
  sliderProps: NumericSliderProps;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
      <div className="min-w-44 flex-1 space-y-1">
        <div className="text-base font-semibold leading-snug text-[color:var(--ui-text)]">{label}</div>
        {description && (
          <div className="text-sm leading-snug text-[color:var(--ui-text)]/78">{description}</div>
        )}
      </div>
      <NumericSlider {...sliderProps} className="min-w-56 max-w-80" />
    </div>
  );
}
