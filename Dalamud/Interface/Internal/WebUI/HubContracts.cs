using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Shared contracts and route-mapping helpers for the unified built-in Dalamud Hub window.
/// </summary>
internal static class HubContracts
{
    public const string SectionInstalled = "installed";
    public const string SectionDiscover  = "discover";
    public const string SectionProfiles  = "profiles";
    public const string SectionChangelogs = "changelogs";
    public const string SectionSettings  = "settings";
    public const string SectionAbout     = "about";

    /// <summary>
    /// Maps a legacy <see cref="PluginInstallerOpenKind"/> target to the unified Hub section and sub-tab.
    /// </summary>
    public static HubNavState MapInstallerOpenKind(PluginInstallerOpenKind kind, string? searchText = null) =>
        kind switch
        {
            PluginInstallerOpenKind.AllPlugins =>
                new HubNavState(SectionDiscover, "all", searchText ?? string.Empty),
            PluginInstallerOpenKind.InstalledPlugins =>
                new HubNavState(SectionInstalled, "all", searchText ?? string.Empty),
            PluginInstallerOpenKind.UpdateablePlugins =>
                new HubNavState(SectionInstalled, "updatable", searchText ?? string.Empty),
            PluginInstallerOpenKind.Changelogs =>
                new HubNavState(SectionChangelogs, "plugins", searchText ?? string.Empty),
            PluginInstallerOpenKind.DalamudChangelogs =>
                new HubNavState(SectionChangelogs, "dalamud", searchText ?? string.Empty),
            _ =>
                new HubNavState(SectionInstalled, "all", searchText ?? string.Empty),
        };

    /// <summary>
    /// Maps a legacy <see cref="SettingsOpenKind"/> target to the unified Hub section and settings sub-tab.
    /// </summary>
    public static HubNavState MapSettingsOpenKind(SettingsOpenKind kind, string? searchText = null) =>
        kind switch
        {
            SettingsOpenKind.General =>
                new HubNavState(SectionSettings, "general", searchText ?? string.Empty),
            SettingsOpenKind.LookAndFeel =>
                new HubNavState(SectionSettings, "look", searchText ?? string.Empty),
            SettingsOpenKind.Plugin =>
                new HubNavState(SectionSettings, "plugins", searchText ?? string.Empty),
            SettingsOpenKind.ServerInfoBar =>
                new HubNavState(SectionSettings, "dtr", searchText ?? string.Empty),
            SettingsOpenKind.Experimental =>
                new HubNavState(SectionSettings, "experimental", searchText ?? string.Empty),
            SettingsOpenKind.About =>
                new HubNavState(SectionAbout, string.Empty, searchText ?? string.Empty),
            _ =>
                new HubNavState(SectionSettings, "general", searchText ?? string.Empty),
        };

    internal sealed record HubNavState
    (
        [property: JsonPropertyName("section")]    string Section,
        [property: JsonPropertyName("subTab")]     string SubTab,
        [property: JsonPropertyName("searchText")] string SearchText
    );

    internal sealed record HubBusyState
    (
        [property: JsonPropertyName("busy")]      bool    Busy,
        [property: JsonPropertyName("operation")] string  Operation,
        [property: JsonPropertyName("target")]    string? Target,
        [property: JsonPropertyName("error")]     string? Error
    );

    internal sealed record InstalledPluginDto
    (
        [property: JsonPropertyName("workingId")]        string                  WorkingId,
        [property: JsonPropertyName("internalName")]     string                  InternalName,
        [property: JsonPropertyName("name")]             string                  Name,
        [property: JsonPropertyName("author")]           string?                 Author,
        [property: JsonPropertyName("punchline")]        string?                 Punchline,
        [property: JsonPropertyName("description")]      string?                 Description,
        [property: JsonPropertyName("version")]          string                  Version,
        [property: JsonPropertyName("state")]            string                  State,
        [property: JsonPropertyName("isLoaded")]         bool                    IsLoaded,
        [property: JsonPropertyName("isDev")]            bool                    IsDev,
        [property: JsonPropertyName("isTesting")]        bool                    IsTesting,
        [property: JsonPropertyName("isOutdated")]       bool                    IsOutdated,
        [property: JsonPropertyName("isBanned")]         bool                    IsBanned,
        [property: JsonPropertyName("banReason")]        string?                 BanReason,
        [property: JsonPropertyName("isFavorite")]       bool                    IsFavorite,
        [property: JsonPropertyName("isPinned")]         bool                    IsPinned,
        [property: JsonPropertyName("hasMainUi")]        bool                    HasMainUi,
        [property: JsonPropertyName("hasConfigUi")]      bool                    HasConfigUi,
        [property: JsonPropertyName("hasUpdate")]        bool                    HasUpdate,
        [property: JsonPropertyName("updateVersion")]    string?                 UpdateVersion,
        [property: JsonPropertyName("repoUrl")]          string?                 RepoUrl,
        [property: JsonPropertyName("iconUrl")]          string?                 IconUrl,
        [property: JsonPropertyName("tags")]             IReadOnlyList<string>   Tags,
        [property: JsonPropertyName("canToggle")]        bool                    CanToggle,
        [property: JsonPropertyName("toggleBlockReason")] string?                ToggleBlockReason,
        [property: JsonPropertyName("hasTestingOptIn")]  bool                    HasTestingOptIn,
        [property: JsonPropertyName("canUseTesting")]    bool                    CanUseTesting,
        [property: JsonPropertyName("hasConfigFile")]    bool                    HasConfigFile,
        [property: JsonPropertyName("hasConfigDir")]     bool                    HasConfigDir
    );

    internal sealed record AvailablePluginDto
    (
        [property: JsonPropertyName("internalName")]       string                InternalName,
        [property: JsonPropertyName("name")]               string                Name,
        [property: JsonPropertyName("author")]             string?               Author,
        [property: JsonPropertyName("punchline")]          string?               Punchline,
        [property: JsonPropertyName("description")]        string?               Description,
        [property: JsonPropertyName("version")]            string                Version,
        [property: JsonPropertyName("testingVersion")]     string?               TestingVersion,
        [property: JsonPropertyName("repoUrl")]            string                RepoUrl,
        [property: JsonPropertyName("iconUrl")]            string?               IconUrl,
        [property: JsonPropertyName("projectUrl")]         string?               ProjectUrl,
        [property: JsonPropertyName("downloadCount")]      long                  DownloadCount,
        [property: JsonPropertyName("lastUpdate")]         long                  LastUpdate,
        [property: JsonPropertyName("tags")]               IReadOnlyList<string> Tags,
        [property: JsonPropertyName("isInstalled")]        bool                  IsInstalled,
        [property: JsonPropertyName("isTestingExclusive")] bool                  IsTestingExclusive,
        [property: JsonPropertyName("isSupported")]        bool                  IsSupported,
        [property: JsonPropertyName("canUseTesting")]      bool                  CanUseTesting,
        [property: JsonPropertyName("changelog")]          string?               Changelog
    );

    internal sealed record ProfilePluginDto
    (
        [property: JsonPropertyName("workingId")]          string WorkingId,
        [property: JsonPropertyName("internalName")]       string InternalName,
        [property: JsonPropertyName("name")]               string Name,
        [property: JsonPropertyName("isEnabledInProfile")] bool   IsEnabledInProfile,
        [property: JsonPropertyName("isInstalled")]        bool   IsInstalled
    );

    internal sealed record ProfileDto
    (
        [property: JsonPropertyName("guid")]          string                          Guid,
        [property: JsonPropertyName("name")]          string                          Name,
        [property: JsonPropertyName("isEnabled")]     bool                            IsEnabled,
        [property: JsonPropertyName("isDefault")]     bool                            IsDefault,
        [property: JsonPropertyName("startupPolicy")] string                          StartupPolicy,
        [property: JsonPropertyName("pluginCount")]   int                             PluginCount,
        [property: JsonPropertyName("plugins")]       IReadOnlyList<ProfilePluginDto> Plugins
    );

    internal sealed record HubPluginsSnapshot
    (
        [property: JsonPropertyName("pluginsReady")]   bool                              PluginsReady,
        [property: JsonPropertyName("reposReady")]     bool                              ReposReady,
        [property: JsonPropertyName("safeMode")]       bool                              SafeMode,
        [property: JsonPropertyName("apiLevel")]       int                               ApiLevel,
        [property: JsonPropertyName("updatableCount")] int                               UpdatableCount,
        [property: JsonPropertyName("failedRepos")]    IReadOnlyList<string>             FailedRepos,
        [property: JsonPropertyName("installed")]      IReadOnlyList<InstalledPluginDto> Installed,
        [property: JsonPropertyName("available")]      IReadOnlyList<AvailablePluginDto> Available,
        [property: JsonPropertyName("profiles")]       IReadOnlyList<ProfileDto>         Profiles
    );

    internal sealed record PluginRepoDto
    (
        [property: JsonPropertyName("url")]                  string Url,
        [property: JsonPropertyName("isEnabled")]            bool   IsEnabled,
        [property: JsonPropertyName("isThirdParty")]         bool   IsThirdParty,
        [property: JsonPropertyName("state")]                string State,
        [property: JsonPropertyName("enabledPluginCount")]   int    EnabledPluginCount,
        [property: JsonPropertyName("installedPluginCount")] int    InstalledPluginCount,
        [property: JsonPropertyName("availablePluginCount")] int    AvailablePluginCount
    );

    internal sealed record DevLocationDto
    (
        [property: JsonPropertyName("path")]      string Path,
        [property: JsonPropertyName("isEnabled")] bool   IsEnabled
    );

    internal sealed record DtrEntryDto
    (
        [property: JsonPropertyName("title")]   string Title,
        [property: JsonPropertyName("visible")] bool   Visible
    );

    internal sealed record GeneralSettingsDto
    (
        [property: JsonPropertyName("language")]               string?               Language,
        [property: JsonPropertyName("availableLanguages")]     IReadOnlyList<string> AvailableLanguages,
        [property: JsonPropertyName("generalChatType")]        string                GeneralChatType,
        [property: JsonPropertyName("availableChatTypes")]     IReadOnlyList<string> AvailableChatTypes,
        [property: JsonPropertyName("waitForPluginsOnLoad")]   bool                  WaitForPluginsOnLoad,
        [property: JsonPropertyName("dutyFinderTaskbarFlash")] bool                  DutyFinderTaskbarFlash,
        [property: JsonPropertyName("dutyFinderChatMessage")]  bool                  DutyFinderChatMessage,
        [property: JsonPropertyName("printDalamudWelcomeMsg")] bool                  PrintDalamudWelcomeMsg,
        [property: JsonPropertyName("printPluginsWelcomeMsg")] bool                  PrintPluginsWelcomeMsg,
        [property: JsonPropertyName("doButtonsSystemMenu")]    bool                  DoButtonsSystemMenu,
        [property: JsonPropertyName("isMbCollect")]            bool                  IsMbCollect
    );

    internal sealed record LookSettingsDto
    (
        [property: JsonPropertyName("globalUiScale")]                  float GlobalUiScale,
        [property: JsonPropertyName("windowIsImmersive")]              bool  WindowIsImmersive,
        [property: JsonPropertyName("isWindows11")]                    bool  IsWindows11,
        [property: JsonPropertyName("toggleUiHide")]                   bool  ToggleUiHide,
        [property: JsonPropertyName("toggleUiHideDuringCutscenes")]    bool  ToggleUiHideDuringCutscenes,
        [property: JsonPropertyName("toggleUiHideDuringGpose")]        bool  ToggleUiHideDuringGpose,
        [property: JsonPropertyName("isFocusManagementEnabled")]       bool  IsFocusManagementEnabled,
        [property: JsonPropertyName("multiMonitorWindows")]            bool  MultiMonitorWindows,
        [property: JsonPropertyName("isDocking")]                      bool  IsDocking,
        [property: JsonPropertyName("enablePluginUiAdditionalOptions")] bool EnablePluginUiAdditionalOptions,
        [property: JsonPropertyName("enablePluginUiSoundEffects")]     bool  EnablePluginUiSoundEffects,
        [property: JsonPropertyName("showTsm")]                        bool  ShowTsm,
        [property: JsonPropertyName("openInstalledByDefault")]         bool  OpenInstalledByDefault,
        [property: JsonPropertyName("reduceMotions")]                  bool  ReduceMotions,
        [property: JsonPropertyName("allowSeasonalEvents")]            bool  AllowSeasonalEvents,
        [property: JsonPropertyName("imeStateIndicatorOpacity")]       float ImeStateIndicatorOpacity,
        [property: JsonPropertyName("enableGamepadNav")]               bool  EnableGamepadNav,
        [property: JsonPropertyName("autoExitGamepadNavigation")]      bool  AutoExitGamepadNavigation,
        [property: JsonPropertyName("useLegacyUI")]                    bool  UseLegacyUI
    );

    internal sealed record PluginSettingsDto
    (
        [property: JsonPropertyName("doPluginTest")]
        bool DoPluginTest,
        [property: JsonPropertyName("useSoilPluginManager")]
        bool UseSoilPluginManager,
        [property: JsonPropertyName("profilesEnabled")]
        bool ProfilesEnabled,
        [property: JsonPropertyName("autoUpdateBehavior")]
        string AutoUpdateBehavior,
        [property: JsonPropertyName("updateDisabledPlugins")]
        bool UpdateDisabledPlugins,
        [property: JsonPropertyName("updateDisabledPluginsOnManualUpdate")]
        bool UpdateDisabledPluginsOnManualUpdate,
        [property: JsonPropertyName("sendUpdateNotificationToChat")]
        bool SendUpdateNotificationToChat,
        [property: JsonPropertyName("checkPeriodicallyForUpdates")]
        bool CheckPeriodicallyForUpdates,
        [property: JsonPropertyName("repos")]
        IReadOnlyList<PluginRepoDto> Repos,
        [property: JsonPropertyName("devLocations")]
        IReadOnlyList<DevLocationDto> DevLocations
    );

    internal sealed record DtrSettingsDto
    (
        [property: JsonPropertyName("entries")]       IReadOnlyList<DtrEntryDto> Entries,
        [property: JsonPropertyName("spacing")]       int                        Spacing,
        [property: JsonPropertyName("swapDirection")] bool                       SwapDirection
    );

    internal sealed record ExperimentalSettingsDto
    (
        [property: JsonPropertyName("devMode")]                bool                  DevMode,
        [property: JsonPropertyName("mcpPort")]                int                   McpPort,
        [property: JsonPropertyName("mcpRunning")]             bool                  McpRunning,
        [property: JsonPropertyName("mcpError")]               string?               McpError,
        [property: JsonPropertyName("backgroundBlurStrength")] float                 BackgroundBlurStrength,
        [property: JsonPropertyName("reshadeHandlingMode")]    string                ReshadeHandlingMode,
        [property: JsonPropertyName("reshadeModes")]           IReadOnlyList<string> ReshadeModes
    );

    internal sealed record WebUIThemeDto
    (
        [property: JsonPropertyName("presetId")]        string PresetId,
        [property: JsonPropertyName("accent")]          string Accent,
        [property: JsonPropertyName("surfaceAcrylic")]  string SurfaceAcrylic,
        [property: JsonPropertyName("surfaceGaussian")] string SurfaceGaussian,
        [property: JsonPropertyName("textColor")]       string TextColor,
        [property: JsonPropertyName("borderColor")]     string BorderColor,
        [property: JsonPropertyName("radiusPx")]        float  RadiusPx,
        [property: JsonPropertyName("blurScale")]       float  BlurScale,
        [property: JsonPropertyName("syncToImGui")]     bool   SyncToImGui,
        [property: JsonPropertyName("cssExport")]       string CssExport
    );

    internal sealed record HubSettingsSnapshot
    (
        [property: JsonPropertyName("general")]      GeneralSettingsDto      General,
        [property: JsonPropertyName("look")]         LookSettingsDto         Look,
        [property: JsonPropertyName("theme")]        WebUIThemeDto           Theme,
        [property: JsonPropertyName("plugins")]      PluginSettingsDto       Plugins,
        [property: JsonPropertyName("dtr")]          DtrSettingsDto          Dtr,
        [property: JsonPropertyName("experimental")] ExperimentalSettingsDto Experimental
    );

    internal sealed record HubAboutSnapshot
    (
        [property: JsonPropertyName("dalamudVersion")]         string                DalamudVersion,
        [property: JsonPropertyName("gitBranch")]              string                GitBranch,
        [property: JsonPropertyName("apiLevel")]               int                   ApiLevel,
        [property: JsonPropertyName("clientStructsVersion")]   string                ClientStructsVersion,
        [property: JsonPropertyName("gameVersion")]            string                GameVersion,
        [property: JsonPropertyName("runtimeVersion")]         string                RuntimeVersion,
        [property: JsonPropertyName("managedMemory")]          string                ManagedMemory,
        [property: JsonPropertyName("cefAvailable")]           bool                  CefAvailable,
        [property: JsonPropertyName("dx11ZeroCopy")]           bool                  Dx11ZeroCopy,
        [property: JsonPropertyName("installedPluginCount")]   int                   InstalledPluginCount,
        [property: JsonPropertyName("loadedPluginCount")]      int                   LoadedPluginCount,
        [property: JsonPropertyName("installedPluginAuthors")] IReadOnlyList<string> InstalledPluginAuthors
    );
}
