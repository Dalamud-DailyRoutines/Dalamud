import { Badge, Input, ScrollArea, Skeleton, Surface } from '@dalamud-dr/ui';
import { useMemo, useState } from 'react';
import { type UiMessages } from '@/i18n/messages';
import type { HubPluginsSnapshot } from './types';

interface ChangelogsPaneProps {
  messages: UiMessages;
  snapshot: HubPluginsSnapshot | undefined;
}

export function ChangelogsPane({ messages, snapshot }: ChangelogsPaneProps) {
  const [query, setQuery] = useState('');

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (snapshot?.available ?? [])
      .filter((p) => Boolean(p.changelog?.trim()))
      .filter((p) => !q || p.name.toLowerCase().includes(q) || p.changelog!.toLowerCase().includes(q))
      .sort((a, b) => b.lastUpdate - a.lastUpdate)
      .slice(0, 60);
  }, [snapshot?.available, query]);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2.5 overflow-hidden">
      <Surface material="acrylic" blur={3.2} noise={0.1} className="shrink-0 p-2.5">
        <Input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={messages.hub.changelogs.searchPlaceholder}
        />
      </Surface>
      <Surface material="gaussian" blur={3.6} className="flex min-h-0 flex-1 flex-col overflow-hidden p-2.5">
        <ScrollArea className="min-h-0 flex-1 space-y-2 pr-1">
          {!snapshot ? (
            Array.from({ length: 4 }, (_, idx) => (
              <div
                key={idx}
                className={
                  'space-y-2 rounded-xl border border-[color:var(--ui-border)] ' +
                  'bg-[color:var(--ui-surface-card)] px-3 py-2.5'
                }
              >
                <div className="flex items-center justify-between gap-2">
                  <Skeleton className="h-3.5 w-32" />
                  <Skeleton className="h-4 w-12 rounded-full" />
                </div>
                <Skeleton className="h-3 w-full" />
                <Skeleton className="h-3 w-4/5" />
              </div>
            ))
          ) : items.length === 0 ? (
            <div className="flex h-36 items-center justify-center text-xs text-[color:var(--ui-text-muted)]">
              {messages.hub.changelogs.empty}
            </div>
          ) : (
            items.map((p) => (
              <div
                key={`${p.repoUrl}::${p.internalName}`}
                className={
                  'space-y-1 rounded-xl border border-[color:var(--ui-border)] ' +
                  'bg-[color:var(--ui-surface-card)] px-3 py-2'
                }
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold text-[color:var(--ui-text)]">{p.name}</span>
                  <Badge variant="default" className="font-mono text-[10px]">
                    v{p.version}
                  </Badge>
                </div>
                <pre
                  className={
                    'whitespace-pre-wrap font-sans text-[11px] leading-relaxed ' +
                    'text-[color:var(--ui-text-muted)]'
                  }
                >
                  {p.changelog}
                </pre>
              </div>
            ))
          )}
        </ScrollArea>
      </Surface>
    </div>
  );
}
