using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Dalamud.Game.Chat;
using Dalamud.Game.Text;
using Dalamud.Interface;
using Dalamud.Interface.FontIdentifier;
using Dalamud.Interface.Internal;
using Dalamud.Interface.Internal.ReShadeHandling;
using Dalamud.Interface.Style;
using Dalamud.Interface.Windowing.Persistence;
using Dalamud.IoC.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Profiles.Models;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Plugin.Services;
using Dalamud.Storage;
using Dalamud.Utility;
using Dalamud.Utility.JSON;
using Serilog.Events;
using Windows.Win32.UI.WindowsAndMessaging;
using AutoUpdateBehaviorEnum = Dalamud.Plugin.Internal.AutoUpdate.AutoUpdateBehavior;
using LegacyJsonIgnoreAttribute = Newtonsoft.Json.JsonIgnoreAttribute;
using LegacyJsonPropertyAttribute = Newtonsoft.Json.JsonPropertyAttribute;
using LegacyNullValueHandling = Newtonsoft.Json.NullValueHandling;
using PluginFolderData = Dalamud.Plugin.Internal.Profiles.Models.PluginFolder;
using PluginProfileData = Dalamud.Plugin.Internal.Profiles.Models.PluginProfile;

namespace Dalamud.Configuration.Internal;

/// <summary>
/// Class containing Dalamud settings.
/// </summary>
[Serializable]
[ServiceManager.ProvidedService]
#pragma warning disable SA1015
[InherentDependency<ReliableFileStorage>] // We must still have this when unloading
#pragma warning restore SA1015
internal sealed class DalamudConfiguration : IInternalDisposableService
{
    private static readonly ModuleLog Log = ModuleLog.Create<DalamudConfiguration>();

    internal static DalamudConfiguration? Deserialize(string json) =>
        Deserialize(json, out _);

    private static DalamudConfiguration? Deserialize(string json, out bool migratedFromLegacy)
    {
        if (LegacyDalamudConfigurationLoader.IsLegacyFormat(json))
        {
            migratedFromLegacy = true;
            return LegacyDalamudConfigurationLoader.Deserialize(json);
        }

        migratedFromLegacy = false;
        return JsonSerializer.Deserialize<DalamudConfiguration>(json, InternalJSONOptions.ConfigIndented);
    }

    [JsonIgnore]
    [LegacyJsonIgnore]
    private string? configPath;

    [JsonIgnore]
    [LegacyJsonIgnore]
    private bool isSaveQueued;

    private Task? writeTask;

    /// <summary>
    /// Delegate for the <see cref="DalamudConfiguration.DalamudConfigurationSaved"/> event that occurs when the dalamud configuration is saved.
    /// </summary>
    /// <param name="dalamudConfiguration">The current dalamud configuration.</param>
    public delegate void DalamudConfigurationSavedDelegate(DalamudConfiguration dalamudConfiguration);

    /// <summary>
    /// Event that occurs when dalamud configuration is saved.
    /// </summary>
    public event DalamudConfigurationSavedDelegate? DalamudConfigurationSaved;

    /// <summary>
    /// 仅用于从旧配置迁移主库地址。
    /// </summary>
    [JsonPropertyName("MainRepoUrl")]
    [LegacyJsonProperty("MainRepoUrl")]
    public string? LegacyMainRepoUrl { get; set; }

    /// <summary>
    /// 仅用于运行期将旧插件清单中的 OFFICIAL 还原为迁移前的主库地址。
    /// </summary>
    [JsonIgnore]
    [LegacyJsonIgnore]
    public string MigratedFromMainRepoUrl { get; private set; } = PluginRepository.DEFAULT_SOIL_REPO_URL;

    /// <summary>
    /// Gets or sets 插件安装器列表的分组模式。
    /// </summary>
    public PluginGroupMode PluginListGroupMode { get; set; } = PluginGroupMode.ByRepo;

    /// <summary>
    /// Gets or sets 插件安装器列表的排序方式。
    /// </summary>
    public PluginSortKind PluginListSortKind { get; set; } = PluginSortKind.Alphabetical;

    /// <summary>
    /// Gets or sets a value indicating whether the sidebar of the plugin installer shows labels instead of icons only.
    /// </summary>
    public bool PluginInstallerSidebarExpanded { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the plugin installer uses its compact layout.
    /// </summary>
    public bool PluginInstallerCompact { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the sidebar of the settings window shows labels instead of icons only.
    /// </summary>
    public bool SettingsSidebarExpanded { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the settings window uses its compact layout.
    /// </summary>
    public bool SettingsCompact { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether 样式编辑器侧栏显示文字标签。
    /// </summary>
    public bool StyleEditorSidebarExpanded { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether 样式编辑器使用紧凑布局。
    /// </summary>
    public bool StyleEditorCompact { get; set; }

    /// <summary>
    /// Gets or sets the remembered base logical width of the plugin installer window without the detail pane.
    /// </summary>
    public float PluginInstallerBaseWidth { get; set; }

    /// <summary>
    /// Gets or sets the remembered logical width delta of the plugin installer detail pane.
    /// </summary>
    public float PluginInstallerDetailWidth { get; set; }

    /// <summary>
    /// Gets or sets a list of muted words.
    /// </summary>
    public List<string>? BadWords { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the taskbar should flash once a duty is found.
    /// </summary>
    public bool DutyFinderTaskbarFlash { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether a message should be sent in chat once a duty is found.
    /// </summary>
    public bool DutyFinderChatMessage { get; set; } = true;

    /// <summary>
    /// Gets or sets the language code to load Dalamud localization with.
    /// </summary>
    public string? LanguageOverride { get; set; }

    /// <summary>
    /// Gets or sets the last loaded Dalamud version.
    /// </summary>
    public string? LastVersion { get; set; }

    /// <summary>
    /// Gets or sets a dictionary of seen FTUE levels.
    /// </summary>
    public Dictionary<string, int> SeenFtueLevels { get; set; } = [];

    /// <summary>
    /// Gets or sets the last loaded Dalamud version.
    /// </summary>
    public string? LastChangelogMajorMinor { get; set; }

    /// <summary>
    /// Gets or sets the chat type used by default for plugin messages.
    /// </summary>
    public XivChatType GeneralChatType { get; set; } = XivChatType.Debug;

    /// <summary>
    /// Gets or sets a value indicating whether plugin testing builds should be shown.
    /// </summary>
    public bool DoPluginTest { get; set; }

    /// <summary>
    /// 插件仓库列表。
    /// </summary>
    public List<PluginRepoSettings> RepoList { get; set; } = [];

    /// <summary>
    /// 已合入过的预置插件仓库地址集合。
    /// </summary>
    [JsonObjectCreationHandling(JsonObjectCreationHandling.Populate)]
    public HashSet<string> KnownPresetRepoUrls { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// 仅用于从旧配置迁移第三方仓库列表。
    /// </summary>
    [JsonPropertyName("ThirdRepoList")]
    [LegacyJsonProperty("ThirdRepoList")]
    public List<PluginRepoSettings>? LegacyThirdRepoList { get; set; }

    /// <summary>
    /// 仅用于从旧配置迁移是否添加预置仓库的选项。
    /// </summary>
    [JsonPropertyName("AddPresetThirdRepos")]
    [LegacyJsonProperty("AddPresetThirdRepos")]
    public bool? LegacyAddPresetThirdRepos { get; set; }

    /// <summary>
    /// Gets or sets a list of hidden plugins.
    /// </summary>
    public List<string> HiddenPluginInternalName { get; set; } = [];

    /// <summary>
    /// Gets or sets 旧版收藏插件列表（仅用于首次单向迁移为自定义文件夹，迁移后置空）。
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [LegacyJsonProperty(NullValueHandling = LegacyNullValueHandling.Ignore)]
    public List<string>? FavoritePluginInternalName { get; set; }

    /// <summary>
    /// Gets or sets a list of pinned plugin repository URLs.
    /// </summary>
    public List<string> PinnedRepoUrls { get; set; } = [];

    /// <summary>
    /// Gets or sets a list of bottom-pinned plugin repository URLs.
    /// </summary>
    public List<string> BottomPinnedRepoUrls { get; set; } = [];

    /// <summary>
    /// Gets or sets a value indicating whether developer mode is enabled.
    /// </summary>
    public bool? DevMode { get; set; }

    /// <summary>
    /// Gets or sets the port that the developer mode MCP server listens on. Null uses the default port.
    /// </summary>
    public int MCPPort { get; set; } = 39217;

    /// <summary>
    /// Gets or sets a list of additional settings for devPlugins. The key is the absolute path
    /// to the plugin DLL. This is automatically generated for any plugins in the devPlugins folder.
    /// However by specifiying this value manually, you can add arbitrary files outside the normal
    /// file paths.
    /// </summary>
    public Dictionary<string, DevPluginSettings> DevPluginSettings { get; set; } = [];

    /// <summary>
    /// Gets or sets a list of additional locations that dev plugins should be loaded from. This can
    /// be either a DLL or folder, but should be the absolute path, or a path relative to the currently
    /// injected Dalamud instance.
    /// </summary>
    public List<DevPluginLocationSettings> DevPluginLoadLocations { get; set; } = [];

    /// <summary>
    /// Gets or sets the global UI scale.
    /// </summary>
    public float GlobalUiScale { get; set; } = 1.0f;

    /// <summary>
    /// Gets or sets the default font spec.
    /// </summary>
    public IFontSpec? DefaultFontSpec { get; set; }

    /// <summary>Gets or sets the opacity of the IME state indicator.</summary>
    /// <value>0 will hide the state indicator. 1 will make the state indicator fully visible. Values outside the
    /// range will be clamped to [0, 1].</value>
    /// <remarks>See <see cref="SeIconChar.ImeHiragana"/> to <see cref="SeIconChar.ImeChineseLatin"/>.</remarks>
    public float ImeStateIndicatorOpacity { get; set; } = 1f;

    /// <summary>
    /// Gets or sets a value indicating whether plugin UI should be hidden.
    /// </summary>
    public bool ToggleUiHide { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether plugin UI should be hidden during cutscenes.
    /// </summary>
    public bool ToggleUiHideDuringCutscenes { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether plugin UI should be hidden during GPose.
    /// </summary>
    public bool ToggleUiHideDuringGpose { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether a message containing Dalamud's current version and the number of loaded plugins should be sent at login.
    /// </summary>
    public bool PrintDalamudWelcomeMsg { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether a message containing detailed plugin information should be sent at login.
    /// </summary>
    public bool PrintPluginsWelcomeMsg { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether plugins should be auto-updated.
    /// </summary>
    [Obsolete("Use AutoUpdateBehavior instead.")]
    public bool AutoUpdatePlugins { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether Dalamud should add buttons to the system menu.
    /// </summary>
    public bool DoButtonsSystemMenu { get; set; } = true;

    /// <summary>
    /// Gets or sets the default Dalamud debug log level on startup.
    /// </summary>
    public LogEventLevel LogLevel { get; set; } = LogEventLevel.Information;

    /// <summary>
    /// Gets or sets a value indicating whether to write to log files synchronously.
    /// </summary>
    public bool LogSynchronously { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the debug log should scroll automatically.
    /// </summary>
    public bool LogAutoScroll { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the debug log should open at startup.
    /// </summary>
    public bool LogOpenAtStartup { get; set; }

    /// <summary>
    /// Gets or sets the number of lines to keep for the Dalamud Console window.
    /// </summary>
    public int LogLinesLimit { get; set; } = 10000;

    /// <summary>
    /// Gets or sets a list representing the command history for the Dalamud Console.
    /// </summary>
    public List<string> LogCommandHistory { get; set; } = [];

    /// <summary>
    /// Gets or sets a value indicating whether the dev bar should open at startup.
    /// </summary>
    public bool DevBarOpenAtStartup { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether docking should be globally enabled in ImGui.
    /// </summary>
    public bool IsDocking { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether plugin user interfaces should trigger sound effects.
    /// This setting is effected by the in-game "System Sounds" option and volume.
    /// </summary>
    [SuppressMessage("ReSharper", "InconsistentNaming", Justification = "ABI")]
    public bool EnablePluginUISoundEffects { get; set; } = true;

    /// <summary>
    /// Gets or sets the "sigma" value passed into the shader for Windows. 0 == disabled.
    /// </summary>
    [JsonPropertyName("PluginUiBackgroundBlurStrengthExperimental")]
    [LegacyJsonProperty("PluginUiBackgroundBlurStrengthExperimental")]
    public float PluginUiBackgroundBlurStrength { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether an additional button allowing pinning and clickthrough options should be shown
    /// on plugin title bars when using the Window System.
    /// </summary>
    public bool EnablePluginUiAdditionalOptions { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether viewports should always be disabled.
    /// </summary>
    public bool IsDisableViewport { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether navigation via a gamepad should be globally enabled in ImGui.
    /// </summary>
    public bool IsGamepadNavigationEnabled { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether gamepad navigation turns off once the last navigable window closes.
    /// </summary>
    public bool AutoExitGamepadNavigation { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether focus management is enabled.
    /// </summary>
    public bool IsFocusManagementEnabled { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether to resume game main thread after plugins load.
    /// </summary>
    public bool IsResumeGameAfterPluginLoad { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether any plugin should be loaded when the game is started.
    /// It is reset immediately when read.
    /// </summary>
    public bool PluginSafeMode { get; set; }

    /// <summary>
    /// Gets or sets a value indicating the wait time between plugin unload and plugin assembly unload.
    /// Uses default value that may change between versions if set to null.
    /// </summary>
    public int? PluginWaitBeforeFree { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether crashes during shutdown should be reported.
    /// </summary>
    public bool ReportShutdownCrashes { get; set; }

    /// <summary>
    /// Gets or sets a list of saved styles.
    /// </summary>
    [JsonPropertyName(nameof(SavedStyles))]
    [LegacyJsonProperty(nameof(SavedStyles))]
    public List<StyleModelV1>? SavedStylesOld { get; set; }

    /// <summary>
    /// Gets or sets a list of saved styles.
    /// </summary>
    [JsonPropertyName("SavedStylesVersioned")]
    [LegacyJsonProperty("SavedStylesVersioned")]
    public List<StyleModel>? SavedStyles { get; set; }

    /// <summary>
    /// Gets or sets the name of the currently chosen style.
    /// </summary>
    public string ChosenStyle { get; set; } = "Tropical Sanctuary";

    /// <summary>
    /// Gets or sets per-character style assignments.
    /// </summary>
    public List<CharacterStyleAssignment> CharacterStyleAssignments { get; set; } = [];

    /// <summary>
    /// Gets or sets 当前生效的插件方案 GUID。
    /// </summary>
    public Guid ActiveProfileGUID { get; set; } = ProfileManager.DefaultProfileGUID;

    /// <summary>
    /// Gets or sets 已保存的插件方案列表。
    /// </summary>
    public List<PluginProfileData> PluginProfiles { get; set; } = [];

    /// <summary>
    /// Gets or sets 自定义插件文件夹列表。
    /// </summary>
    public List<PluginFolderData> PluginFolders { get; set; } = [];

    /// <summary>
    /// Gets or sets 角色与插件方案的一对一绑定列表。
    /// </summary>
    public List<CharacterProfileBinding> CharacterProfileBindings { get; set; } = [];

    /// <summary>
    /// Gets or sets 旧版合集列表（仅用于首次单向迁移，迁移后置空）。
    /// </summary>
    [JsonIgnore]
    [LegacyJsonProperty(NullValueHandling = LegacyNullValueHandling.Ignore)]
    public List<ProfileModel>? SavedProfiles { get; set; }

    /// <summary>
    /// Gets or sets 旧版默认合集（仅用于首次单向迁移，迁移后置空）。
    /// </summary>
    [JsonIgnore]
    [LegacyJsonProperty(NullValueHandling = LegacyNullValueHandling.Ignore)]
    public ProfileModel? DefaultProfile { get; set; }

    /// <summary>
    /// Gets or sets the default UI preset.
    /// </summary>
    public PresetModel DefaultUiPreset { get; set; } = new();

    /// <summary>
    /// Gets or sets the order of DTR elements, by title.
    /// </summary>
    public List<string>? DtrOrder { get; set; }

    /// <summary>
    /// Gets or sets the list of ignored DTR elements, by title.
    /// </summary>
    public List<string>? DtrIgnore { get; set; }

    /// <summary>
    /// Gets or sets the spacing used for DTR entries.
    /// </summary>
    public int DtrSpacing { get; set; } = 6;

    /// <summary>
    /// Gets or sets a value indicating whether to swap the
    /// direction in which elements are drawn in the DTR.
    /// False indicates that elements will be drawn from the end of
    /// the left side of the Server Info bar, and continue leftwards.
    /// True indicates the opposite.
    /// </summary>
    public bool DtrSwapDirection { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the title screen menu is shown.
    /// </summary>
    public bool ShowTsm { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether to reduce motions (animations).
    /// </summary>
    public bool? ReduceMotions { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether market board data should be uploaded.
    /// </summary>
    public bool IsMbCollect { get; set; } = true;

    /// <summary>
    /// Gets the ISO 639-1 two-letter code for the language of the effective Dalamud display language.
    /// </summary>
    [JsonIgnore]
    [LegacyJsonIgnore]
    public string EffectiveLanguage
    {
        get
        {
            if (!string.IsNullOrEmpty(this.LanguageOverride))
                return this.LanguageOverride;

            if (Service<Localization>.GetNullable() is { } localization)
                return localization.CurrentLanguageCode;

            try
            {
                return Localization.ResolveUiCultureLanguageCode(CultureInfo.CurrentUICulture);
            }
            catch (Exception)
            {
                return Localization.FallbackLangCode;
            }
        }
    }

    /// <summary>
    /// Gets or sets a value indicating whether to show info on dev bar.
    /// </summary>
    public bool ShowDevBarInfo { get; set; } = true;

    /// <summary>
    /// Gets or sets a list of plugins that testing builds should be downloaded for.
    /// </summary>
    public List<PluginTestingOptIn> PluginTestingOptIns { get; set; } = [];

    /// <summary>
    /// Gets or sets a list of plugins that have opted into or out of auto-updating.
    /// </summary>
    public List<AutoUpdatePreference> PluginAutoUpdatePreferences { get; set; } = [];

    /// <summary>
    /// Gets or sets a list of plugins with their own audio settings.
    /// </summary>
    public List<PluginAudioPreference> PluginAudioPreferences { get; set; } = [];

    /// <summary>
    /// Gets or sets a value indicating whether the FFXIV window should be toggled to immersive mode.
    /// </summary>
    public bool WindowIsImmersive { get; set; }

    /// <summary>Gets or sets the mode specifying how to handle ReShade.</summary>
    [JsonPropertyName("ReShadeHandlingModeV2")]
    [LegacyJsonProperty("ReShadeHandlingModeV2")]
    public ReShadeHandlingMode ReShadeHandlingMode { get; set; } = ReShadeHandlingMode.Default;

    /// <summary>Gets or sets the swap chain hook mode.</summary>
    public SwapChainHelper.HookMode SwapChainHookMode { get; set; } = SwapChainHelper.HookMode.ByteCode;

    /// <summary>
    /// Gets or sets hitch threshold for game network up in milliseconds.
    /// </summary>
    public double GameNetworkUpHitch { get; set; } = 30;

    /// <summary>
    /// Gets or sets hitch threshold for game network down in milliseconds.
    /// </summary>
    public double GameNetworkDownHitch { get; set; } = 30;

    /// <summary>
    /// Gets or sets hitch threshold for framework update in milliseconds.
    /// </summary>
    public double FrameworkUpdateHitch { get; set; } = 50;

    /// <summary>
    /// Gets or sets hitch threshold for ui builder in milliseconds.
    /// </summary>
    public double UiBuilderHitch { get; set; } = 100;

    /// <summary>Gets or sets a value indicating whether to track texture allocation by plugins.</summary>
    public bool UseTexturePluginTracking { get; set; }

    /// <summary>
    /// Gets or sets the page of the plugin installer that is shown by default when opened.
    /// </summary>
    public PluginInstallerOpenKind PluginInstallerOpen { get; set; } = PluginInstallerOpenKind.AllPlugins;

    /// <summary>
    /// Gets or sets a value indicating how auto-updating should behave.
    /// </summary>
    public AutoUpdateBehaviorEnum? AutoUpdateBehavior { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether users should be notified regularly about pending updates.
    /// </summary>
    public bool CheckPeriodicallyForUpdates { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether users should be notified about updates in chat.
    /// </summary>
    public bool SendUpdateNotificationToChat { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether disabled plugins should be auto-updated.
    /// </summary>
    public bool UpdateDisabledPlugins { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether disabled plugins should be updated when updating manually.
    /// </summary>
    public bool UpdateDisabledPluginsOnManualUpdate { get; set; }

    /// <summary>
    /// Gets or sets a value indicating where notifications are anchored to on the screen.
    /// </summary>
    public Vector2 NotificationAnchorPosition { get; set; } = new(1f, 1f);

    /// <summary>
    /// Gets or sets a value indicating whether seasonal events, such as April Fools, should be allowed to run.
    /// </summary>
    public bool AllowSeasonalEvents { get; set; } = true;

#pragma warning disable SA1600
#pragma warning disable SA1516
    // XLCore/XoM compatibility until they move it out
    public string? DalamudBetaKey  { get; set; }
    public string? DalamudBetaKind { get; set; }
#pragma warning restore SA1516
#pragma warning restore SA1600

    /// <summary>
    /// Gets or sets the order of plugins using the <see cref="ITooltip"/> service (internal name).
    /// </summary>
    public List<string> TooltipOrder { get; set; } = [];

    /// <summary>
    /// Gets or sets the list of plugins that the user has disabled custom tooltips for (internal name).
    /// </summary>
    public List<string> TooltipIgnore { get; set; } = [];

    /// <summary>
    /// Load a configuration from the provided path.
    /// </summary>
    /// <param name="path">Path to read from.</param>
    /// <param name="fs">File storage.</param>
    /// <returns>The deserialized configuration file.</returns>
    public static async Task<DalamudConfiguration> Load(string path, ReliableFileStorage fs)
    {
        DalamudConfiguration? deserialized       = null;
        var                   migratedFromLegacy = false;

        try
        {
            await fs.ReadAllTextAsync
            (
                path,
                text =>
                {
                    // If this reads as null, the file was empty, that's no good
                    deserialized = Deserialize(text, out migratedFromLegacy) ?? throw new Exception("Read config was null.");
                }
            );
        }
        catch (FileNotFoundException)
        {
            // ignored
        }
        catch (Exception e)
        {
            Log.Error(e, "Could not load configuration at {Path}, creating new", path);
            LegacyDalamudConfigurationLoader.BackupCorruptConfig(path);
        }

        deserialized            ??= new DalamudConfiguration();
        deserialized.configPath =   path;

        if (migratedFromLegacy)
        {
            Log.Information("Migrated legacy Newtonsoft.Json configuration format at {Path} to System.Text.Json", path);
            deserialized.QueueSave();
        }

        try
        {
            deserialized.SetDefaults();
            deserialized.Cleanup();
        }
        catch (Exception e)
        {
            Log.Error(e, "Failed to set defaults or cleanup");
        }

        return deserialized;
    }

    /// <summary>
    /// Save the configuration at the path it was loaded from, at the next frame.
    /// </summary>
    public void QueueSave() => this.isSaveQueued = true;

    /// <summary>
    /// Immediately save the configuration.
    /// </summary>
    public void ForceSave()
    {
        this.Save();
        this.isSaveQueued = false;
        this.writeTask?.GetAwaiter().GetResult();
    }

    /// <inheritdoc/>
    void IInternalDisposableService.DisposeService()
    {
        // Make sure that we save, if a save is queued while we are shutting down
        this.Update();

        // Wait for the write task to finish
        this.writeTask?.Wait();
    }

    /// <summary>
    /// Save the file, if needed. Only needs to be done once a frame.
    /// </summary>
    internal void Update()
    {
        if (this.isSaveQueued)
        {
            this.Save();
            this.isSaveQueued = false;
        }
    }

    private void SetDefaults()
    {
#pragma warning disable CS0618
        // "Reduced motion"
        if (!this.ReduceMotions.HasValue)
        {
            // https://source.chromium.org/chromium/chromium/src/+/main:ui/gfx/animation/animation_win.cc;l=29?q=ReducedMotion&ss=chromium
            var  winAnimEnabled = 0;
            bool success;

            unsafe
            {
                success = Windows.Win32.PInvoke.SystemParametersInfo
                (
                    SYSTEM_PARAMETERS_INFO_ACTION.SPI_GETCLIENTAREAANIMATION,
                    0,
                    &winAnimEnabled,
                    0
                );
            }

            if (!success)
            {
                Log.Warning
                    ("Failed to get Windows animation setting, assuming reduced motion is off (GetLastError: {GetLastError:X})", Marshal.GetLastPInvokeError());
                this.ReduceMotions = false;
            }
            else
            {
                this.ReduceMotions = winAnimEnabled == 0;
            }
        }

        // Migrate old auto-update setting to new auto-update behavior
        this.AutoUpdateBehavior ??= this.AutoUpdatePlugins ?
                                        AutoUpdateBehaviorEnum.UpdateAll :
                                        AutoUpdateBehaviorEnum.OnlyNotify;

        if (this.AutoUpdateBehavior == AutoUpdateBehaviorEnum.UpdateMainRepo)
            this.AutoUpdateBehavior = AutoUpdateBehaviorEnum.UpdateAll;

        this.MigrateAndMergeRepos();

        this.DevMode ??= this.DevPluginLoadLocations.Count != 0 || this.DevBarOpenAtStartup;
#pragma warning restore CS0618
    }

    public bool ShouldSerializeLegacyMainRepoUrl() => false;

    public bool ShouldSerializeLegacyThirdRepoList() => false;

    public bool ShouldSerializeLegacyAddPresetThirdRepos() => false;

    private void MigrateAndMergeRepos()
    {
        this.KnownPresetRepoUrls = [with(StringComparer.OrdinalIgnoreCase), .. this.KnownPresetRepoUrls];

        var modified = false;

        var effectiveLegacyMainRepo = this.LegacyMainRepoUrl;

        if (effectiveLegacyMainRepo.IsNullOrWhitespace() ||
            PluginRepository.InvalidLegacyMainRepos.Any(x => effectiveLegacyMainRepo.Contains(x, StringComparison.OrdinalIgnoreCase)))
        {
            effectiveLegacyMainRepo = PluginRepository.DEFAULT_SOIL_REPO_URL;
        }

        this.MigratedFromMainRepoUrl = effectiveLegacyMainRepo;

        var hasLegacyConfig = this.LegacyMainRepoUrl         != null ||
                              this.LegacyThirdRepoList       != null ||
                              this.LegacyAddPresetThirdRepos != null;

        if (hasLegacyConfig)
        {
            var merged = new List<PluginRepoSettings>();
            var seen   = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void TryAddRepo(string? url, bool isEnabled, string? name = null)
            {
                if (url.IsNullOrWhitespace())
                    return;

                var trimmed = url.Trim();
                if (!seen.Add(trimmed))
                    return;

                merged.Add
                (
                    new PluginRepoSettings
                    {
                        Url       = trimmed,
                        Name      = name,
                        IsEnabled = isEnabled
                    }
                );
            }

            foreach (var repo in this.RepoList)
                TryAddRepo(repo.Url, repo.IsEnabled, repo.Name);

            TryAddRepo(effectiveLegacyMainRepo, true);

            if (this.LegacyThirdRepoList != null)
            {
                foreach (var repo in this.LegacyThirdRepoList)
                    TryAddRepo(repo.Url, repo.IsEnabled, repo.Name);
            }

            this.RepoList = merged;

            if (this.LegacyAddPresetThirdRepos == false)
            {
                foreach (var presetUrl in PluginRepository.PresetRepos)
                    this.KnownPresetRepoUrls.Add(presetUrl);
            }

            MigratePinnedRepoList(this.PinnedRepoUrls,       effectiveLegacyMainRepo);
            MigratePinnedRepoList(this.BottomPinnedRepoUrls, effectiveLegacyMainRepo);

            this.LegacyMainRepoUrl         = null;
            this.LegacyThirdRepoList       = null;
            this.LegacyAddPresetThirdRepos = null;
            modified                       = true;
        }

        var existingUrls = new HashSet<string>
        (
            this.RepoList.Where(r => !r.Url.IsNullOrWhitespace()).Select(r => r.Url.Trim()),
            StringComparer.OrdinalIgnoreCase
        );

        foreach (var presetUrl in PluginRepository.PresetRepos)
        {
            if (!this.KnownPresetRepoUrls.Add(presetUrl))
                continue;

            modified = true;

            if (!existingUrls.Add(presetUrl))
                continue;

            this.RepoList.Add
            (
                new PluginRepoSettings
                {
                    Url       = presetUrl,
                    IsEnabled = true
                }
            );
        }

        if (modified)
            this.QueueSave();
    }

    private static void MigratePinnedRepoList(List<string> list, string migratedMainRepoUrl)
    {
        var seen    = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var updated = new List<string>(list.Count);

        foreach (var item in list)
        {
#pragma warning disable CS0618
            var mapped = item is SpecialPluginSource.MainRepo or "主库" ?
                             migratedMainRepoUrl :
                             item;
#pragma warning restore CS0618
            if (seen.Add(mapped))
                updated.Add(mapped);
        }

        list.Clear();
        list.AddRange(updated);
    }

    // Unsure of the cause, but a null URL repo is possible
    private void Cleanup() => this.RepoList.RemoveAll(repo => repo.Url.IsNullOrEmpty());

    private void Save()
    {
        ThreadSafety.AssertMainThread();
        if (this.configPath is null)
            throw new InvalidOperationException("configPath is not set.");

        // Wait for previous write to finish
        this.writeTask?.Wait();

        this.writeTask = Task.Run
        (async () =>
            {
                await Service<ReliableFileStorage>.Get().WriteAllTextAsync
                (
                    this.configPath,
                    JsonSerializer.Serialize(this, InternalJSONOptions.ConfigIndented)
                );
                Log.Verbose("Configuration saved");
            }
        ).ContinueWith
        (t =>
            {
                if (t.IsFaulted)
                {
                    Log.Error
                    (
                        t.Exception,
                        "Failed to save configuration to {Path}",
                        this.configPath
                    );
                }
            }
        );

        foreach (var action in Delegate.EnumerateInvocationList(this.DalamudConfigurationSaved))
        {
            try
            {
                action(this);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Exception during raise of {handler}", action.Method.ToString());
            }
        }
    }
}
