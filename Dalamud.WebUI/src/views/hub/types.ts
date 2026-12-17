export type HubSection = 'installed' | 'discover' | 'profiles' | 'changelogs' | 'settings' | 'about';

export interface HubNavState {
  readonly section: HubSection;
  readonly subTab: string;
  readonly searchText: string;
}

export interface HubBusyState {
  readonly busy: boolean;
  readonly operation: string;
  readonly target: string | null;
  readonly error: string | null;
}

export interface InstalledPluginDto {
  readonly workingId: string;
  readonly internalName: string;
  readonly name: string;
  readonly author: string | null;
  readonly punchline: string | null;
  readonly description: string | null;
  readonly version: string;
  readonly state: string;
  readonly isLoaded: boolean;
  readonly isDev: boolean;
  readonly isTesting: boolean;
  readonly isOutdated: boolean;
  readonly isBanned: boolean;
  readonly banReason: string | null;
  readonly isFavorite: boolean;
  readonly isPinned: boolean;
  readonly hasMainUi: boolean;
  readonly hasConfigUi: boolean;
  readonly hasUpdate: boolean;
  readonly updateVersion: string | null;
  readonly repoUrl: string | null;
  readonly iconUrl: string | null;
  readonly tags: readonly string[];
  readonly canToggle: boolean;
  readonly toggleBlockReason: string | null;
  readonly hasTestingOptIn: boolean;
  readonly canUseTesting: boolean;
  readonly hasConfigFile: boolean;
  readonly hasConfigDir: boolean;
}

export interface AvailablePluginDto {
  readonly internalName: string;
  readonly name: string;
  readonly author: string | null;
  readonly punchline: string | null;
  readonly description: string | null;
  readonly version: string;
  readonly testingVersion: string | null;
  readonly repoUrl: string;
  readonly iconUrl: string | null;
  readonly projectUrl: string | null;
  readonly downloadCount: number;
  readonly lastUpdate: number;
  readonly tags: readonly string[];
  readonly isInstalled: boolean;
  readonly isTestingExclusive: boolean;
  readonly isSupported: boolean;
  readonly canUseTesting: boolean;
  readonly changelog: string | null;
}

export interface ProfilePluginDto {
  readonly workingId: string;
  readonly internalName: string;
  readonly name: string;
  readonly isEnabledInProfile: boolean;
  readonly isInstalled: boolean;
}

export interface ProfileDto {
  readonly guid: string;
  readonly name: string;
  readonly isEnabled: boolean;
  readonly isDefault: boolean;
  readonly startupPolicy: string;
  readonly pluginCount: number;
  readonly plugins: readonly ProfilePluginDto[];
}

export interface HubPluginsSnapshot {
  readonly pluginsReady: boolean;
  readonly reposReady: boolean;
  readonly safeMode: boolean;
  readonly apiLevel: number;
  readonly updatableCount: number;
  readonly failedRepos: readonly string[];
  readonly installed: readonly InstalledPluginDto[];
  readonly available: readonly AvailablePluginDto[];
  readonly profiles: readonly ProfileDto[];
}

export interface PluginRepoDto {
  readonly url: string;
  readonly isEnabled: boolean;
  readonly isThirdParty: boolean;
  readonly state: string;
  readonly enabledPluginCount: number;
  readonly installedPluginCount: number;
  readonly availablePluginCount: number;
}

export interface DevLocationDto {
  readonly path: string;
  readonly isEnabled: boolean;
}

export interface DtrEntryDto {
  readonly title: string;
  readonly visible: boolean;
}

export interface WebUIThemeDto {
  readonly presetId: string;
  readonly accent: string;
  readonly surfaceAcrylic: string;
  readonly surfaceGaussian: string;
  readonly textColor: string;
  readonly borderColor: string;
  readonly radiusPx: number;
  readonly blurScale: number;
  readonly syncToImGui: boolean;
  readonly cssExport: string;
}

export interface HubSettingsSnapshot {
  readonly general: {
    readonly language: string | null;
    readonly availableLanguages: readonly string[];
    readonly generalChatType: string;
    readonly availableChatTypes: readonly string[];
    readonly waitForPluginsOnLoad: boolean;
    readonly dutyFinderTaskbarFlash: boolean;
    readonly dutyFinderChatMessage: boolean;
    readonly printDalamudWelcomeMsg: boolean;
    readonly printPluginsWelcomeMsg: boolean;
    readonly doButtonsSystemMenu: boolean;
    readonly isMbCollect: boolean;
  };
  readonly look: {
    readonly globalUiScale: number;
    readonly windowIsImmersive: boolean;
    readonly isWindows11: boolean;
    readonly toggleUiHide: boolean;
    readonly toggleUiHideDuringCutscenes: boolean;
    readonly toggleUiHideDuringGpose: boolean;
    readonly isFocusManagementEnabled: boolean;
    readonly multiMonitorWindows: boolean;
    readonly isDocking: boolean;
    readonly enablePluginUiAdditionalOptions: boolean;
    readonly enablePluginUiSoundEffects: boolean;
    readonly showTsm: boolean;
    readonly openInstalledByDefault: boolean;
    readonly reduceMotions: boolean;
    readonly allowSeasonalEvents: boolean;
    readonly imeStateIndicatorOpacity: number;
    readonly enableGamepadNav: boolean;
    readonly autoExitGamepadNavigation: boolean;
    readonly useLegacyUI: boolean;
    readonly defaultFontSummary?: string;
  };
  readonly theme: WebUIThemeDto;
  readonly plugins: {
    readonly doPluginTest: boolean;
    readonly useSoilPluginManager: boolean;
    readonly profilesEnabled: boolean;
    readonly autoUpdateBehavior: string;
    readonly autoUpdatePreferences: readonly {
      readonly workingPluginId: string;
      readonly kind: 'AlwaysUpdate' | 'NeverUpdate';
    }[];
    readonly updateDisabledPlugins: boolean;
    readonly updateDisabledPluginsOnManualUpdate: boolean;
    readonly sendUpdateNotificationToChat: boolean;
    readonly checkPeriodicallyForUpdates: boolean;
    readonly repos: readonly PluginRepoDto[];
    readonly devLocations: readonly DevLocationDto[];
  };
  readonly dtr: {
    readonly entries: readonly DtrEntryDto[];
    readonly spacing: number;
    readonly swapDirection: boolean;
  };
  readonly experimental: {
    readonly devMode: boolean;
    readonly mcpPort: number;
    readonly mcpRunning: boolean;
    readonly mcpError: string | null;
    readonly backgroundBlurStrength: number;
    readonly reshadeHandlingMode: string;
    readonly reshadeModes: readonly string[];
  };
}

export interface HubAboutSnapshot {
  readonly dalamudVersion: string;
  readonly gitBranch: string;
  readonly apiLevel: number;
  readonly clientStructsVersion: string;
  readonly gameVersion: string;
  readonly runtimeVersion: string;
  readonly managedMemory: string;
  readonly cefAvailable: boolean;
  readonly dx11ZeroCopy: boolean;
  readonly installedPluginCount: number;
  readonly loadedPluginCount: number;
  readonly installedPluginAuthors: readonly string[];
}
