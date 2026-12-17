import { cn } from '@dalamud-dr/ui';
import { resourceUrl } from '@dalamud-dr/webview';
import { Sparkles } from 'lucide-react';
import { useState } from 'react';

export interface DalamudLogoProps {
  readonly size?: number;
  readonly className?: string;
}

// optical centroid of logo.png sits at (~60.1%, ~43.2%); shift inside 84% box
export function DalamudLogo({ size = 28, className }: DalamudLogoProps) {
  const [failed, setFailed] = useState(false);

  return (
    <div
      style={{ width: size, height: size }}
      className={cn(
        'flex shrink-0 items-center justify-center overflow-hidden border',
        'border-[color:var(--ui-border)] bg-[color:var(--ui-surface-control)] select-none',
        size <= 32 ? 'rounded-[7px]' : 'rounded-lg',
        className,
      )}
    >
      {!failed ? (
        <img
          src={resourceUrl('assets/logo.png')}
          alt="Dalamud"
          onError={() => setFailed(true)}
          style={{ transform: 'translate(-8%, 6.5%) scale(0.84)' }}
          className="h-full w-full object-contain"
        />
      ) : (
        <Sparkles
          style={{ width: Math.round(size * 0.52), height: Math.round(size * 0.52) }}
          className="text-[color:var(--ui-accent)]"
        />
      )}
    </div>
  );
}
