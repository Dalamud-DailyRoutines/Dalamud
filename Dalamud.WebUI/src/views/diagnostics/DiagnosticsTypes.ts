export type DiagnosticsTab = 'draw' | 'framework' | 'hooks' | 'profiler' | 'hitch' | 'webview';

export type WebViewWindowStateKind = 'visible' | 'hidden' | 'closing' | 'dormant';

export interface DrawStatRow {
  readonly pluginName: string;
  readonly internalName: string;
  readonly lastMs: number;
  readonly maxMs: number;
  readonly averageMs: number;
  readonly leakedStacks: number;
  readonly leakedStyles: number;
  readonly leakedColors: number;
  readonly leakedFonts: number;
  readonly leakedDisableds: number;
}

export interface FrameworkStatRow {
  readonly method: string;
  readonly lastMs: number;
  readonly maxMs: number;
  readonly averageMs: number;
}

export interface HookStatRow {
  readonly guid: string;
  readonly detour: string;
  readonly assembly: string;
  readonly isDalamud: boolean;
  readonly addressHex?: string | null;
  readonly moduleOffset?: string | null;
  readonly status: string;
  readonly backend: string;
}

export interface ProfilerEntryDto {
  readonly id: number;
  readonly depth: number;
  readonly chainDepth: number;
  readonly name: string;
  readonly memberName: string;
  readonly fileName: string;
  readonly lineNumber: number;
  readonly parentName?: string | null;
  readonly startTime: number;
  readonly endTime: number;
  readonly durationMs: number;
  readonly isMainThread: boolean;
}

export interface ProfilerEventDto {
  readonly name: string;
  readonly startTime: number;
}

export interface HitchSettingsDto {
  readonly uiBuilderHitch: number;
  readonly frameworkUpdateHitch: number;
  readonly gameNetworkUpHitch: number;
  readonly gameNetworkDownHitch: number;
}

export interface WebViewWindowRow {
  readonly surfaceId: string;
  readonly title: string;
  readonly state: WebViewWindowStateKind;
  readonly isOpen: boolean;
  readonly isHidden: boolean;
  readonly isVisible: boolean;
  readonly isDormant: boolean;
  readonly gcRemainingMs: number;
  readonly width: number;
  readonly height: number;
  readonly capturedFrames: number;
  readonly lastCopyMs: number;
}

export interface WebViewGCSummaryDto {
  readonly hostRunning: boolean;
  readonly activeSurfaceCount: number;
  readonly hostIdleRemainingMs: number;
  readonly surfaceGraceMs: number;
  readonly hostGraceMs: number;
  readonly windows: readonly WebViewWindowRow[];
}

export interface DiagnosticsSnapshot {
  readonly drawStatsEnabled: boolean;
  readonly drawTotalLastMs: number;
  readonly drawTotalAvgMs: number;
  readonly drawCollectiveAvgMs: number;
  readonly drawRows: readonly DrawStatRow[];
  readonly frameworkStatsEnabled: boolean;
  readonly frameworkTotalLastMs: number;
  readonly frameworkTotalAvgMs: number;
  readonly frameworkCollectiveAvgMs: number;
  readonly frameworkRows: readonly FrameworkStatRow[];
  readonly hookRows: readonly HookStatRow[];
  readonly profilerMinTime: number;
  readonly profilerMaxTime: number;
  readonly profilerLaneCount: number;
  readonly profilerEntries: readonly ProfilerEntryDto[];
  readonly profilerEvents: readonly ProfilerEventDto[];
  readonly hitch: HitchSettingsDto;
  readonly webView: WebViewGCSummaryDto;
}
