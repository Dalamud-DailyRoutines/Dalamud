import { Badge, Button, ScrollArea, Skeleton, Surface } from '@dalamud-dr/ui';
import { ExternalLink, Terminal } from 'lucide-react';
import { DalamudLogo } from '@/components/DalamudLogo';
import { type UIMessages } from '@/i18n/messages';
import { invokeSafe } from '@/utils/bridge';
import type { HubAboutSnapshot } from './types';

interface AboutPaneProps {
  messages: UIMessages;
  about: HubAboutSnapshot | undefined;
}

const OSS_PROJECTS = [
  'Dalamud goatcorp',
  'Dalamud DailyRoutines',
  'FFXIVClientStructs',
  'Lumina',
  'Reloaded Libraries',
  'DotNetCorePlugins',
  'nlohmann/json',
  'nmd',
  'MinHook',
  'SRELL',
  'STB Libraries',
  'WinUI 3',
  'Dual-Kawase-Blur',
  'mimalloc',
  'libdeflate',
  'safetyhook',
  'CEF / CefSharp',
  'React',
  'Tailwind CSS',
  'Motion',
];

export function AboutPane({ messages, about }: AboutPaneProps) {
  const t = messages.hub.about;
  const cleanRuntime = about?.runtimeVersion.replace(/^\.NET\s+/i, '') ?? '';

  const stats: readonly { label: string; value: string }[] = about
    ? [
        { label: t.dalamudVersion, value: about.dalamudVersion },
        { label: t.branch, value: about.gitBranch },
        { label: t.apiLevel, value: String(about.apiLevel) },
        { label: t.clientStructs, value: about.clientStructsVersion },
        { label: t.gameVersion, value: about.gameVersion },
        { label: t.runtime, value: cleanRuntime },
        { label: t.managedMemory, value: about.managedMemory },
        { label: t.loadedPlugins, value: `${about.loadedPluginCount} / ${about.installedPluginCount}` },
      ]
    : [];

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2.5 overflow-hidden">
      <Surface material="acrylic" blur={3.6} noise={0.1} className="shrink-0 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <DalamudLogo size={44} />
            <div>
              <h2 className="text-base font-extrabold tracking-tight text-[color:var(--ui-text)]">
                Dalamud
              </h2>
              <p className="mt-0.5 text-xs text-[color:var(--ui-text-muted)]">{t.subtitle}</p>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="pillBlue"
              size="xs"
              onClick={() => void invokeSafe('hub.action.openConsole')}
            >
              <Terminal className="size-3" />
              <span>{t.openConsole}</span>
            </Button>
            <Button
              variant="secondary"
              size="xs"
              onClick={() =>
                void invokeSafe('hub.action.openUrl', {
                  url: 'https://github.com/Dalamud-DailyRoutines/Dalamud',
                })
              }
            >
              <ExternalLink className="size-3" />
              <span>{t.openRepo}</span>
            </Button>
          </div>
        </div>
      </Surface>

      <Surface material="gaussian" blur={3.6} className="flex min-h-0 flex-1 flex-col overflow-hidden p-3">
        <ScrollArea className="@container min-h-0 flex-1 space-y-3 pr-1">
          <div className="grid grid-cols-12 gap-2">
            {about
              ? stats.map((row) => (
                  <div
                    key={row.label}
                    className={
                      'col-span-12 flex flex-col gap-0.5 rounded-xl border border-[color:var(--ui-border)] ' +
                      'bg-[color:var(--ui-surface-card)] px-3 py-2 @sm:col-span-6'
                    }
                  >
                    <span className="text-[10.5px] text-[color:var(--ui-text-muted)]">{row.label}</span>
                    <span className="truncate font-mono text-xs font-semibold tabular-nums text-[color:var(--ui-text)]">
                      {row.value}
                    </span>
                  </div>
                ))
              : Array.from({ length: 8 }, (_, idx) => (
                  <div
                    key={idx}
                    className={
                      'col-span-12 flex flex-col gap-1.5 rounded-xl border border-[color:var(--ui-border)] ' +
                      'bg-[color:var(--ui-surface-card)] px-3 py-2 @sm:col-span-6'
                    }
                  >
                    <Skeleton className="h-2.5 w-20" />
                    <Skeleton className="h-3.5 w-32" />
                  </div>
                ))}
          </div>

          <div
            className={
              'space-y-2 rounded-xl border border-[color:var(--ui-border)] ' +
              'bg-[color:var(--ui-surface-card)] p-3 text-xs'
            }
          >
            <div className="font-semibold text-[color:var(--ui-text)]">{t.creditsOss}</div>
            <div className="flex flex-wrap gap-1.5">
              {OSS_PROJECTS.map((name) => (
                <Badge
                  key={name}
                  variant="outline"
                  className="font-mono text-[10.5px] font-normal text-[color:var(--ui-text-muted)]"
                >
                  {name}
                </Badge>
              ))}
            </div>
            <div className="pt-0.5 text-[10.5px] text-[color:var(--ui-text-muted)]">{t.creditsLicense}</div>
          </div>
        </ScrollArea>
      </Surface>
    </div>
  );
}
