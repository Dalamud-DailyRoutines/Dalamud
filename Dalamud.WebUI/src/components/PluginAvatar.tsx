import { cn } from '@dalamud-dr/ui';
import { useReducer } from 'react';

interface PluginAvatarProps {
  readonly name: string;
  readonly iconUrl?: string | null;
  readonly size?: number;
  readonly className?: string;
}

const AVATAR_PALETTES = [
  'from-sky-500/24 to-blue-600/28 text-[color:var(--ui-text)] border-sky-500/30',
  'from-indigo-500/24 to-violet-600/28 text-[color:var(--ui-text)] border-indigo-500/30',
  'from-emerald-500/24 to-teal-600/28 text-[color:var(--ui-text)] border-emerald-500/30',
  'from-rose-500/24 to-pink-600/28 text-[color:var(--ui-text)] border-rose-500/30',
  'from-amber-500/24 to-orange-600/28 text-[color:var(--ui-text)] border-amber-500/30',
  'from-cyan-500/24 to-sky-600/28 text-[color:var(--ui-text)] border-cyan-500/30',
  'from-fuchsia-500/24 to-purple-600/28 text-[color:var(--ui-text)] border-fuchsia-500/30',
  'from-lime-500/24 to-emerald-600/28 text-[color:var(--ui-text)] border-lime-500/30',
] as const;

const FAILED_ICON_URLS = new Set<string>();

export function clearFailedAvatarCache(): void {
  FAILED_ICON_URLS.clear();
}

function isSafeIconUrl(url: string | undefined): url is string {
  return Boolean(url && /^https?:\/\//i.test(url));
}

function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function extractMonogram(name: string): string {
  const cleaned = name.trim();
  if (!cleaned) return '?';

  const words = cleaned.split(/[\s._-]+/).filter(Boolean);
  if (words.length >= 2) {
    const first = [...words[0]][0] ?? '';
    const second = [...words[1]][0] ?? '';
    return `${first}${second}`.toUpperCase();
  }

  const caps = cleaned.match(/[A-Z0-9]/g);
  if (caps && caps.length >= 2) {
    return `${caps[0]}${caps[1]}`.toUpperCase();
  }

  return [...cleaned].slice(0, 2).join('').toUpperCase();
}

export function PluginAvatar({ name, iconUrl, size = 56, className }: PluginAvatarProps) {
  const rawUrl = iconUrl?.trim();
  const validUrl = isSafeIconUrl(rawUrl) && !FAILED_ICON_URLS.has(rawUrl) ? rawUrl : undefined;
  // A cached image may load before a passive effect runs. Let the browser paint it
  // directly, and only use the monogram for missing or failed resources.
  const [, showFallback] = useReducer((count: number) => count + 1, 0);
  if (validUrl) {
    return (
      <img
        key={validUrl}
        src={validUrl}
        alt={name}
        style={{ width: size, height: size }}
        referrerPolicy="no-referrer"
        onError={() => {
          FAILED_ICON_URLS.add(validUrl);
          showFallback();
        }}
        className={cn('shrink-0 object-contain select-none', className)}
      />
    );
  }

  const palette = AVATAR_PALETTES[hashString(name) % AVATAR_PALETTES.length];
  const monogram = extractMonogram(name);

  return (
    <div
      style={{ width: size, height: size }}
      className={cn(
        'flex shrink-0 items-center justify-center overflow-hidden rounded-lg select-none',
        'border bg-gradient-to-br',
        palette,
        className,
      )}
    >
      <span className="font-mono text-sm font-bold tracking-tight">{monogram}</span>
    </div>
  );
}
