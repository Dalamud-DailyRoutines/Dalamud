import { Badge, Button, Input, Popover, ScrollArea, Select, TogglePill, Tooltip, cn } from '@dalamud-dr/ui';
import { Filter, Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { type UIMessages } from '@/i18n/messages';
import { LOG_LEVELS, type LogLevelName, type PluginFilterDto } from './ConsoleTypes';

interface SourceFilterPopoverProps {
  t: UIMessages['console'];
  knownSources: readonly string[];
  selectedSource: string;
  onSelectSource: (source: string) => void;
  pluginFilters: readonly PluginFilterDto[];
  onPushFilters: (next: readonly PluginFilterDto[]) => void;
}

export function SourceFilterPopover({
  t,
  knownSources,
  selectedSource,
  onSelectSource,
  pluginFilters,
  onPushFilters,
}: SourceFilterPopoverProps) {
  const [open, setOpen] = useState(false);

  const handleAddSourceFilter = () => {
    if (pluginFilters.some((f) => f.source.toLowerCase() === selectedSource.toLowerCase())) {
      return;
    }
    onPushFilters([...pluginFilters, { source: selectedSource, level: 'Debug', filter: '' }]);
  };

  return (
    <Popover
      open={open}
      onOpenChange={setOpen}
      align="end"
      minWidth={320}
      maxHeight={320}
      trigger={
        <TogglePill
          size="sm"
          aria-label={t.filters}
          title={t.filters}
          active={open || pluginFilters.length > 0}
          onClick={() => setOpen((v) => !v)}
        >
          <Filter className="size-3.5" />
          <span className="lg:hidden xl:inline">{t.filters}</span>
          {pluginFilters.length > 0 && (
            <span className="font-mono tabular-nums">({pluginFilters.length})</span>
          )}
        </TogglePill>
      }
    >
      <div className="w-80 max-w-full space-y-2.5 p-2.5 text-sm" data-dalamud-interactive="">
        <div className="text-sm font-semibold text-[color:var(--ui-text)]">{t.filters}</div>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            size="sm"
            value={selectedSource}
            options={knownSources.map((src) => ({ value: src, label: src }))}
            onValueChange={onSelectSource}
            className="min-w-36 flex-1"
          />
          <Button variant="pillBlue" size="sm" onClick={handleAddSourceFilter}>
            <Plus className="size-3.5" />
            <span>{t.addSource}</span>
          </Button>
        </div>
        {pluginFilters.length > 0 && (
          <ScrollArea
            className={
              'flex max-h-40 flex-col gap-1.5 border-t border-[color:var(--ui-border-subtle)] ' +
              'pt-2 pr-1'
            }
          >
            {pluginFilters.map((pf) => (
              <div key={pf.source} className="flex flex-wrap items-center gap-1.5">
                <Badge variant="secondary" className="shrink-0">
                  {pf.source}
                </Badge>
                <Select
                  size="xs"
                  value={pf.level}
                  options={LOG_LEVELS.map((lvl) => ({ value: lvl, label: `${lvl}+` }))}
                  onValueChange={(nextLvl) =>
                    onPushFilters(
                      pluginFilters.map((item) =>
                        item.source === pf.source
                          ? { ...item, level: nextLvl as LogLevelName }
                          : item,
                      ),
                    )
                  }
                  className="min-w-20"
                />
                <Input
                  value={pf.filter}
                  placeholder={t.sourceRegexPlaceholder}
                  onChange={(e) =>
                    onPushFilters(
                      pluginFilters.map((item) =>
                        item.source === pf.source ? { ...item, filter: e.target.value } : item,
                      ),
                    )
                  }
                  className={cn(
                    'h-7 min-w-20 flex-1 text-xs',
                    pf.filterError && 'border-rose-500',
                  )}
                />
                <Tooltip content={t.removeSource} side="left">
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={t.removeSource}
                    onClick={() =>
                      onPushFilters(pluginFilters.filter((item) => item.source !== pf.source))
                    }
                  >
                    <Trash2 className="size-3" />
                  </Button>
                </Tooltip>
              </div>
            ))}
          </ScrollArea>
        )}
      </div>
    </Popover>
  );
}
