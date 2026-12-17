export interface DevBarState {
  readonly branch: string;
  readonly version: string;
  readonly gameVersion: string;
  readonly clientStructsVersion: string;
  readonly runtimeVersion: string;
  readonly apiLevel: number;
  readonly canOpenCrashMenu: boolean;
  readonly safeMode: boolean;
  readonly loadBannedPlugins: boolean;
  readonly devBarOpenAtStartup: boolean;
  readonly showDevBarInfo: boolean;
  readonly logSynchronously: boolean;
  readonly logLevel: string;
  readonly logLevels: readonly string[];
  readonly addonLifecycleEnabled: boolean;
  readonly agentLifecycleEnabled: boolean;
  readonly monospaceTestWindows: boolean;
  readonly imguiDemoWindow: boolean;
  readonly implotDemoWindow: boolean;
  readonly imguiMetricsWindow: boolean;
  readonly gameUiHidden: boolean;
  readonly stats: {
    readonly frameText: string;
    readonly fps: number;
    readonly managedMemoryText: string;
    readonly videoMemoryText: string;
  } | null;
  readonly currentLanguage: string;
  readonly applicableLanguages: readonly string[];
}

export type MenuKey = 'dalamud' | 'draw' | 'game' | 'plugins' | 'localization';

export interface FlyoutPos {
  readonly top: number;
  readonly left: number;
  readonly flipLeft: boolean;
  readonly width: number;
  readonly height: number;
}
