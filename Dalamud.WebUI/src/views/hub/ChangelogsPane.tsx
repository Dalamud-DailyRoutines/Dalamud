import { Input, Skeleton } from '@dalamud-dr/ui';
import { useMemo, useState } from 'react';
import { type UIMessages } from '@/i18n/messages';
import { HubScrollArea } from './HubScrollArea';
import type { HubPluginsSnapshot } from './types';

interface ChangelogsPaneProps {
  messages: UIMessages;
  snapshot: HubPluginsSnapshot | undefined;
}

function formatUnixDate(ts: number): string {
  if (!ts || !Number.isFinite(ts)) return '';
  const ms = ts > 1e12 ? ts : ts * 1000;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '';
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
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
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div className="shrink-0 border-b border-[color:var(--ui-border-subtle)] px-4 py-3">
        <Input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={messages.hub.changelogs.searchPlaceholder}
          className="h-9 text-sm"
        />
      </div>
      <HubScrollArea page="changelogs" className="min-h-0 flex-1">
        {!snapshot ? (
          <div className="divide-y divide-[color:var(--ui-border-subtle)]">
            {Array.from({ length: 4 }, (_, idx) => (
              <div key={idx} className="space-y-2 px-4 py-3.5">
                <div className="flex items-center justify-between gap-2">
                  <Skeleton className="h-4 w-36" />
                  <Skeleton className="h-3.5 w-24" />
                </div>
                <Skeleton className="h-3.5 w-full" />
                <Skeleton className="h-3.5 w-4/5" />
              </div>
            ))}
          </div>
        ) : items.length === 0 ? (
          <div className="flex h-44 items-center justify-center text-sm text-[color:var(--ui-text-muted)]">
            {messages.hub.changelogs.empty}
          </div>
        ) : (
          <div className="divide-y divide-[color:var(--ui-border-subtle)]">
            {items.map((p) => {
              const dateText = formatUnixDate(p.lastUpdate);
              return (
                <div key={`${p.repoUrl}::${p.internalName}`} className="space-y-2 px-4 py-3.5">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <div className="flex items-baseline gap-2.5">
                      <span className="text-lg font-bold leading-snug text-[color:var(--ui-text)]">{p.name}</span>
                      <span className="font-mono text-xs text-[color:var(--ui-text-muted)]">
                        v{p.version}
                      </span>
                    </div>
                    {dateText && (
                      <span className="font-mono text-xs tabular-nums text-[color:var(--ui-text-muted)]">
                        {dateText}
                      </span>
                    )}
                  </div>
                  <pre
                    className={
                      'whitespace-pre-wrap font-sans text-sm leading-relaxed ' +
                      'text-[color:var(--ui-text)]/88'
                    }
                  >
                    {p.changelog}
                  </pre>
                </div>
              );
            })}
          </div>
        )}
      </HubScrollArea>
    </div>
  );
}
