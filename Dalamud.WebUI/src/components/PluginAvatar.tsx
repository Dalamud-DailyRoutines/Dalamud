import { cn } from '@dalamud-dr/ui';
import { useEffect, useState } from 'react';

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
  const [loadedUrl, setLoadedUrl] = useState<string | null>(null);
  const [failedUrl, setFailedUrl] = useState<string | null>(null);

  useEffect(() => {
    setLoadedUrl(null);
    setFailedUrl(null);
  }, [validUrl]);

  const showImg = Boolean(validUrl && failedUrl !== validUrl);
  const imgReady = showImg && loadedUrl === validUrl;
  const palette = AVATAR_PALETTES[hashString(name) % AVATAR_PALETTES.length];
  const monogram = extractMonogram(name);

  return (
    <div
      style={{ width: size, height: size }}
      className={cn(
        'relative flex shrink-0 items-center justify-center overflow-hidden rounded-lg select-none',
        imgReady ? 'bg-transparent' : cn('border bg-gradient-to-br', palette),
        className,
      )}
    >
      {!imgReady && (
        <span className="font-mono text-sm font-bold tracking-tight">
          {monogram}
        </span>
      )}
      {showImg && (
        <img
          src={validUrl}
          alt={name}
          loading="lazy"
          decoding="async"
          referrerPolicy="no-referrer"
          onLoad={() => setLoadedUrl(validUrl ?? null)}
          onError={() => {
            if (validUrl) {
              FAILED_ICON_URLS.add(validUrl);
              setFailedUrl(validUrl);
            }
          }}
          className={cn(
            'absolute inset-0 h-full w-full rounded-lg object-contain transition-opacity duration-150',
            imgReady ? 'opacity-100' : 'opacity-0',
          )}
        />
      )}
    </div>
  );
}
