using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration;
using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Game.ClientState.GamePad;
using Dalamud.Game.Gui.Dtr;
using Dalamud.Game.Text;
using Dalamud.Interface.FontIdentifier;
using Dalamud.Interface.GameFonts;
using Dalamud.Interface.ImGuiFontChooserDialog;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.ReShadeHandling;
using Dalamud.Interface.ManagedFontAtlas.Internals;
using Dalamud.Interface.WebView.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.AutoUpdate;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Services;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Manages unified Hub settings read/write mutations, About snapshots, and sub-service delegation.
/// </summary>
internal sealed class HubSettingsService
{
    private static readonly ModuleLog Log = ModuleLog.Create<HubSettingsService>();

    private readonly Dalamud              dalamud;
    private readonly DalamudConfiguration configuration;
    private readonly Localization         localization;
    private readonly InterfaceManager     interfaceManager;
    private readonly WebViewManager       webViewManager;
    private readonly Framework            framework;
    private readonly Action               onChanged;

    private SingleFontChooserDialog? activeFontDialog;

    public HubSettingsService
    (
        Dalamud              dalamud,
        DalamudConfiguration configuration,
        Localization         localization,
        InterfaceManager     interfaceManager,
        WebViewManager       webViewManager,
        Framework            framework,
        Action               onChanged
    )
    {
        this.dalamud          = dalamud;
        this.configuration    = configuration;
        this.localization     = localization;
        this.interfaceManager = interfaceManager;
        this.webViewManager   = webViewManager;
        this.framework        = framework;
        this.onChanged        = onChanged;
        this.Repos            = new HubRepoSettingsService(configuration, framework, onChanged);
        this.Theme = new HubThemeService
        (
            configuration,
            interfaceManager,
            webViewManager,
            framework,
            onChanged
        );
    }

    public HubRepoSettingsService Repos { get; }

    public HubThemeService Theme { get; }

    public HubContracts.HubSettingsSnapshot BuildSettingsSnapshot()
    {
        var dtrBar = Service<DtrBar>.GetNullable();
        var repos  = this.Repos.BuildRepoDtos();
        var devLocs = this.configuration.DevPluginLoadLocations
                          .Select(d => new HubContracts.DevLocationDto(d.Path, d.IsEnabled))
                          .ToArray();
        var dtrEntries = BuildDtrEntries(this.configuration, dtrBar);

        return new HubContracts.HubSettingsSnapshot
        (
            General: this.BuildGeneralSettingsDto(),
            Look: this.BuildLookSettingsDto(),
            Theme: this.Theme.BuildThemeDto(),
            Plugins: new HubContracts.PluginSettingsDto
            (
                DoPluginTest: this.configuration.DoPluginTest,
                UseSoilPluginManager: this.configuration.UseSoilPluginManager,
                ProfilesEnabled: this.configuration.ProfilesEnabled,
                AutoUpdateBehavior: (this.configuration.AutoUpdateBehavior ?? AutoUpdateBehavior.None).ToString(),
                AutoUpdatePreferences: this.configuration.PluginAutoUpdatePreferences
                    .Select(p => new HubContracts.UpdateRuleDto(p.WorkingPluginId, p.Kind.ToString())).ToArray(),
                UpdateDisabledPlugins: this.configuration.UpdateDisabledPlugins,
                UpdateDisabledPluginsOnManualUpdate: this.configuration.UpdateDisabledPluginsOnManualUpdate,
                SendUpdateNotificationToChat: this.configuration.SendUpdateNotificationToChat,
                CheckPeriodicallyForUpdates: this.configuration.CheckPeriodicallyForUpdates,
                Repos: repos,
                DevLocations: devLocs
            ),
            Dtr: new HubContracts.DtrSettingsDto
            (
                Entries: dtrEntries,
                Spacing: Math.Clamp(this.configuration.DtrSpacing, 0, 40),
                SwapDirection: this.configuration.DtrSwapDirection
            ),
            Experimental: new HubContracts.ExperimentalSettingsDto
            (
                DevMode: this.configuration.DevMode ?? false,
                McpPort: this.configuration.MCPPort,
                McpRunning: MCPRuntime.IsRunning,
                McpError: MCPRuntime.LastError,
                BackgroundBlurStrength: this.configuration.PluginUiBackgroundBlurStrength,
                ReshadeHandlingMode: this.configuration.ReShadeHandlingMode.ToString(),
                ReshadeModes: Enum.GetNames<ReShadeHandlingMode>()
            )
        );
    }

    public HubContracts.HubAboutSnapshot BuildAboutSnapshot()
    {
        var pluginManager = Service<PluginManager>.GetNullable();
        var caps          = this.webViewManager.GetCapabilities();

        var installedCount = 0;
        var loadedCount    = 0;
        var authorSet      = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

        if (pluginManager is not null)
        {
            using (pluginManager.GetSyncScope())
            {
                foreach (var p in pluginManager.InstalledPlugins)
                {
                    installedCount++;
                    if (p.IsLoaded)
                        loadedCount++;

                    var rawAuthor = p.Manifest?.Author;
                    if (string.IsNullOrWhiteSpace(rawAuthor))
                        continue;

                    var splitOpts = StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries;

                    foreach (var part in rawAuthor.Split([',', ';', '/'], splitOpts))
                    {
                        if (!string.IsNullOrWhiteSpace(part))
                            authorSet.Add(part);
                    }
                }
            }
        }

        return new HubContracts.HubAboutSnapshot
        (
            DalamudVersion: Versioning.GetScmVersion(),
            GitBranch: Versioning.GetGitBranch() ?? "unknown",
            ApiLevel: PluginManager.DalamudApiLevel,
            ClientStructsVersion: Versioning.GetGitHashClientStructs(),
            GameVersion: this.dalamud.StartInfo.GameVersion?.ToString() ?? "unknown",
            RuntimeVersion: RuntimeInformation.FrameworkDescription,
            ManagedMemory: Util.FormatBytes(GC.GetTotalMemory(false)),
            CefAvailable: caps.IsCEFRuntimeInstalled,
            Dx11ZeroCopy: caps.SupportsDX11ZeroCopy,
            InstalledPluginCount: installedCount,
            LoadedPluginCount: loadedCount,
            InstalledPluginAuthors: authorSet.Take(60).ToArray()
        );
    }

    public void OpenFontSelector() =>
        this.framework.RunOnTick
        (() =>
            {
                if (this.activeFontDialog is not null)
                    return;

                var faf = Service<FontAtlasFactory>.GetNullable();
                if (faf is null)
                    return;

                var fcd = new SingleFontChooserDialog(faf, $"{nameof(HubSettingsService)}:Default");
                if (faf.DefaultFontSpec is SingleFontSpec singleSpec)
                    fcd.SelectedFont = singleSpec;

                fcd.FontFamilyExcludeFilter =  x => x is DalamudDefaultFontAndFamilyId;
                this.activeFontDialog       =  fcd;
                this.interfaceManager.Draw  += fcd.Draw;

                fcd.ResultTask.ContinueWith
                (r => this.framework.RunOnTick
                 (() =>
                     {
                         this.interfaceManager.Draw -= fcd.Draw;
                         if (ReferenceEquals(this.activeFontDialog, fcd))
                             this.activeFontDialog = null;

                         fcd.Dispose();

                         _ = r.Exception;
                         if (!r.IsCompletedSuccessfully)
                             return;

                         this.configuration.DefaultFontSpec = r.Result;
                         this.configuration.QueueSave();
                         faf.DefaultFontSpecOverride = null;
                         this.interfaceManager.RebuildFonts();
                         this.interfaceManager.InvokeFontChanged();
                         this.webViewManager.NotifyThemeChanged();
                         this.onChanged();
                     }
                 )
                );
            }
        );

    public void ResetFont() =>
        this.framework.RunOnTick
        (() =>
            {
                var faf = Service<FontAtlasFactory>.GetNullable();
                if (faf is null)
                    return;

                var resetSpec = new SingleFontSpec
                {
                    FontId = new GameFontAndFamilyId(GameFontFamily.Axis)
                };

                this.configuration.DefaultFontSpec = resetSpec;
                this.configuration.QueueSave();
                faf.DefaultFontSpecOverride = null;
                this.interfaceManager.RebuildFonts();
                this.interfaceManager.InvokeFontChanged();
                this.webViewManager.NotifyThemeChanged();
                this.onChanged();
            }
        );

    public void PatchSettings(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object)
            return;

        var cloned = payload.Clone();
        this.framework.RunOnTick(() => this.PatchSettingsOnMainThread(cloned));
    }

    public void MutateDtr(string action, string title, bool? visible)
    {
        this.framework.RunOnTick
        (() =>
            {
                var dtrBar = Service<DtrBar>.GetNullable();
                var order  = this.configuration.DtrOrder ??= [];
                var ignore = this.configuration.DtrIgnore ??= [];

                switch (action)
                {
                    case "moveUp":
                        var upIdx = order.IndexOf(title);

                        if (upIdx > 0)
                        {
                            (order[upIdx], order[upIdx - 1]) = (order[upIdx - 1], order[upIdx]);
                            dtrBar?.MakeDirty(title);
                        }

                        break;
                    case "moveDown":
                        var dnIdx = order.IndexOf(title);

                        if (dnIdx >= 0 && dnIdx < order.Count - 1)
                        {
                            (order[dnIdx], order[dnIdx + 1]) = (order[dnIdx + 1], order[dnIdx]);
                            dtrBar?.MakeDirty(title);
                        }

                        break;
                    case "toggle" when visible.HasValue:
                        if (visible.Value)
                            ignore.RemoveAll(x => x == title);
                        else if (!ignore.Contains(title))
                            ignore.Add(title);
                        dtrBar?.MakeDirty(title);
                        break;
                    default:
                        return;
                }

                this.configuration.QueueSave();
                this.onChanged();
            }
        );
    }

    private HubContracts.GeneralSettingsDto BuildGeneralSettingsDto()
    {
        var languages = Localization.ApplicableLangCodes
                                    .Prepend("en")
                                    .Distinct(StringComparer.OrdinalIgnoreCase)
                                    .ToArray();
        var chatTypes = Enum.GetNames<XivChatType>();

        return new HubContracts.GeneralSettingsDto
        (
            Language: this.configuration.EffectiveLanguage,
            AvailableLanguages: languages,
            GeneralChatType: this.configuration.GeneralChatType.ToString(),
            AvailableChatTypes: chatTypes,
            WaitForPluginsOnLoad: this.configuration.IsResumeGameAfterPluginLoad,
            DutyFinderTaskbarFlash: this.configuration.DutyFinderTaskbarFlash,
            DutyFinderChatMessage: this.configuration.DutyFinderChatMessage,
            PrintDalamudWelcomeMsg: this.configuration.PrintDalamudWelcomeMsg,
            PrintPluginsWelcomeMsg: this.configuration.PrintPluginsWelcomeMsg,
            DoButtonsSystemMenu: this.configuration.DoButtonsSystemMenu,
            IsMbCollect: this.configuration.IsMbCollect
        );
    }

    private HubContracts.LookSettingsDto BuildLookSettingsDto()
    {
        var fontSpec    = Service<FontAtlasFactory>.GetNullable()?.DefaultFontSpec       ?? this.configuration.DefaultFontSpec;
        var fontSummary = fontSpec?.ToLocalizedString(CultureInfo.CurrentUICulture.Name) ?? string.Empty;

        return new
        (
            GlobalUiScale: this.configuration.GlobalUiScale,
            WindowIsImmersive: this.configuration.WindowIsImmersive,
            IsWindows11: Util.IsWindows11(),
            ToggleUiHide: this.configuration.ToggleUiHide,
            ToggleUiHideDuringCutscenes: this.configuration.ToggleUiHideDuringCutscenes,
            ToggleUiHideDuringGpose: this.configuration.ToggleUiHideDuringGpose,
            IsFocusManagementEnabled: this.configuration.IsFocusManagementEnabled,
            MultiMonitorWindows: !this.configuration.IsDisableViewport,
            IsDocking: this.configuration.IsDocking,
            EnablePluginUiAdditionalOptions: this.configuration.EnablePluginUiAdditionalOptions,
            EnablePluginUiSoundEffects: this.configuration.EnablePluginUISoundEffects,
            ShowTsm: this.configuration.ShowTsm,
            OpenInstalledByDefault: this.configuration.PluginInstallerOpen == PluginInstallerOpenKind.InstalledPlugins,
            ReduceMotions: this.configuration.ReduceMotions ?? false,
            AllowSeasonalEvents: this.configuration.AllowSeasonalEvents,
            ImeStateIndicatorOpacity: this.configuration.ImeStateIndicatorOpacity,
            EnableGamepadNav: this.configuration.IsGamepadNavigationEnabled,
            AutoExitGamepadNavigation: this.configuration.AutoExitGamepadNavigation,
            UseLegacyUI: this.configuration.UseLegacyUI,
            DefaultFontSummary: fontSummary
        );
    }

    private void PatchSettingsOnMainThread(JsonElement payload)
    {
        var    c           = this.configuration;
        var    reloadRepos = false;
        var    syncUIFlags = false;
        float? nextScale   = null;

        foreach (var prop in payload.EnumerateObject())
        {
            if (this.TryApplyGeneralPatch(c, prop))
                continue;

            if (this.TryApplyLookPatch(c, prop, ref syncUIFlags, ref nextScale))
                continue;

            if (TryApplyPluginAndDtrPatch(c, prop, ref reloadRepos))
                continue;

            TryApplyExperimentalPatch(c, prop);
        }

        c.QueueSave();
        this.ApplyScaleAndUIFlags(c, nextScale, syncUIFlags);

        if (reloadRepos)
            _ = Service<PluginManager>.GetNullable()?.ReloadAllReposAsync();

        this.onChanged();
    }

    private static readonly Dictionary<string, Action<DalamudConfiguration, bool>> GeneralBoolSetters =
        new(StringComparer.Ordinal)
        {
            ["waitForPluginsOnLoad"]   = (c, v) => c.IsResumeGameAfterPluginLoad = v,
            ["dutyFinderTaskbarFlash"] = (c, v) => c.DutyFinderTaskbarFlash = v,
            ["dutyFinderChatMessage"]  = (c, v) => c.DutyFinderChatMessage = v,
            ["printDalamudWelcomeMsg"] = (c, v) => c.PrintDalamudWelcomeMsg = v,
            ["printPluginsWelcomeMsg"] = (c, v) => c.PrintPluginsWelcomeMsg = v,
            ["doButtonsSystemMenu"]    = (c, v) => c.DoButtonsSystemMenu = v,
            ["isMbCollect"]            = (c, v) => c.IsMbCollect = v,
        };

    private static readonly Dictionary<string, Action<DalamudConfiguration, bool>> LookBoolSetters =
        new(StringComparer.Ordinal)
        {
            ["toggleUiHide"]                    = (c, v) => c.ToggleUiHide = v,
            ["toggleUiHideDuringCutscenes"]     = (c, v) => c.ToggleUiHideDuringCutscenes = v,
            ["toggleUiHideDuringGpose"]         = (c, v) => c.ToggleUiHideDuringGpose = v,
            ["isFocusManagementEnabled"]        = (c, v) => c.IsFocusManagementEnabled = v,
            ["multiMonitorWindows"]             = (c, v) => c.IsDisableViewport = !v,
            ["enablePluginUiAdditionalOptions"] = (c, v) => c.EnablePluginUiAdditionalOptions = v,
            ["enablePluginUiSoundEffects"]      = (c, v) => c.EnablePluginUISoundEffects = v,
            ["showTsm"]                         = (c, v) => c.ShowTsm = v,
            ["openInstalledByDefault"] = (c, v) => c.PluginInstallerOpen = v ?
                                                                               PluginInstallerOpenKind.InstalledPlugins :
                                                                               PluginInstallerOpenKind.AllPlugins,
            ["reduceMotions"]             = (c, v) => c.ReduceMotions = v,
            ["allowSeasonalEvents"]       = (c, v) => c.AllowSeasonalEvents = v,
            ["autoExitGamepadNavigation"] = (c, v) => c.AutoExitGamepadNavigation = v,
            ["useLegacyUI"]               = (c, v) => c.UseLegacyUI = v,
        };

    private static readonly Dictionary<string, Action<DalamudConfiguration, bool>> PluginBoolSetters =
        new(StringComparer.Ordinal)
        {
            ["profilesEnabled"]                     = (c, v) => c.ProfilesEnabled = v,
            ["updateDisabledPlugins"]               = (c, v) => c.UpdateDisabledPlugins = v,
            ["updateDisabledPluginsOnManualUpdate"] = (c, v) => c.UpdateDisabledPluginsOnManualUpdate = v,
            ["sendUpdateNotificationToChat"]        = (c, v) => c.SendUpdateNotificationToChat = v,
            ["checkPeriodicallyForUpdates"]         = (c, v) => c.CheckPeriodicallyForUpdates = v,
            ["dtrSwapDirection"]                    = (c, v) => c.DtrSwapDirection = v,
        };

    private bool TryApplyGeneralPatch(DalamudConfiguration c, JsonProperty prop)
    {
        if (GeneralBoolSetters.TryGetValue(prop.Name, out var setter) &&
            WebUIBridgeJson.TryReadBool(prop.Value, out var bv))
        {
            setter(c, bv);
            return true;
        }

        if (prop.Name == "language")
        {
            var lang = prop.Value.ValueKind == JsonValueKind.String ?
                           prop.Value.GetString() :
                           null;
            var pref = string.IsNullOrWhiteSpace(lang) || lang == "default" ?
                           null :
                           lang;
            this.localization.ApplyLanguagePreference(c, pref);
            return true;
        }

        if (prop.Name            == "generalChatType"    &&
            prop.Value.ValueKind == JsonValueKind.String &&
            Enum.TryParse<XivChatType>(prop.Value.GetString(), out var ct))
        {
            c.GeneralChatType = ct;
            return true;
        }

        return false;
    }

    private bool TryApplyLookPatch
    (
        DalamudConfiguration c,
        JsonProperty         prop,
        ref bool             syncUIFlags,
        ref float?           nextScale
    )
    {
        if (LookBoolSetters.TryGetValue(prop.Name, out var setter) &&
            WebUIBridgeJson.TryReadBool(prop.Value, out var bv))
        {
            setter(c, bv);
            return true;
        }

        switch (prop.Name)
        {
            case "globalUiScale" when WebUIBridgeJson.TryReadClampedFloat(prop.Value, 0.8f, 3.0f, out var clampedScale):
                c.GlobalUiScale = clampedScale;
                nextScale       = clampedScale;
                return true;
            case "windowIsImmersive" when WebUIBridgeJson.TryReadBool(prop.Value, out var immersive):
                c.WindowIsImmersive = immersive;
                this.ApplyImmersiveMode(immersive);
                return true;
            case "isDocking" when WebUIBridgeJson.TryReadBool(prop.Value, out var docking):
                c.IsDocking = docking;
                syncUIFlags = true;
                return true;
            case "imeStateIndicatorOpacity"
                when WebUIBridgeJson.TryReadClampedFloat(prop.Value, 0f, 1f, out var opacity):
                c.ImeStateIndicatorOpacity = opacity;
                return true;
            case "enableGamepadNav" when WebUIBridgeJson.TryReadBool(prop.Value, out var gamepadNav):
                c.IsGamepadNavigationEnabled = gamepadNav;
                syncUIFlags                  = true;
                return true;
            default:
                return false;
        }
    }

    private static void SetUpdateRule(DalamudConfiguration config, JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Object ||
            !Guid.TryParse(WebUIBridgeJson.ReadString(value, "workingPluginId"), out var id) || id == Guid.Empty)
            return;

        var rules = config.PluginAutoUpdatePreferences;
        var kind = WebUIBridgeJson.ReadString(value, "kind");
        if (kind == "remove")
        {
            rules.RemoveAll(p => p.WorkingPluginId == id);
            return;
        }

        if (kind is not ("AlwaysUpdate" or "NeverUpdate"))
            return;

        var pm = Service<PluginManager>.GetNullable();
        if (pm is null || HubPluginCatalogBuilder.FindInstalledByWorkingId(pm, id) is not { IsDev: false })
            return;

        rules.RemoveAll(p => p.WorkingPluginId == id);
        rules.Add(new AutoUpdatePreference(id) { Kind = Enum.Parse<AutoUpdatePreference.OptKind>(kind) });
    }

    private static bool TryApplyPluginAndDtrPatch(DalamudConfiguration c, JsonProperty prop, ref bool reloadRepos)
    {
        if (PluginBoolSetters.TryGetValue(prop.Name, out var setter) &&
            WebUIBridgeJson.TryReadBool(prop.Value, out var bv))
        {
            setter(c, bv);
            return true;
        }

        switch (prop.Name)
        {
            case "doPluginTest" when WebUIBridgeJson.TryReadBool(prop.Value, out var v):
                c.DoPluginTest = v;
                reloadRepos    = true;
                return true;
            case "useSoilPluginManager" when WebUIBridgeJson.TryReadBool(prop.Value, out var v):
                c.UseSoilPluginManager = v;
                reloadRepos            = true;
                return true;
            case "pluginAutoUpdatePreference":
                SetUpdateRule(c, prop.Value);
                return true;
            case "autoUpdateBehavior" when prop.Value.ValueKind == JsonValueKind.String &&
                                           Enum.TryParse<AutoUpdateBehavior>(prop.Value.GetString(), out var aub) && Enum.IsDefined(aub):
                c.AutoUpdateBehavior = aub;
                return true;
            case "dtrSpacing" when WebUIBridgeJson.TryReadClampedInt(prop.Value, 0, 40, out var spacing):
                c.DtrSpacing = spacing;
                return true;
            default:
                return false;
        }
    }

    private static void TryApplyExperimentalPatch(DalamudConfiguration c, JsonProperty prop)
    {
        switch (prop.Name)
        {
            case "devMode" when WebUIBridgeJson.TryReadBool(prop.Value, out var v):
                c.DevMode = v;
                break;
            case "mcpPort" when WebUIBridgeJson.TryReadClampedInt(prop.Value, 0, 65535, out var port):
                c.MCPPort = port;
                break;
            case "backgroundBlurStrength"
                when WebUIBridgeJson.TryReadClampedFloat(prop.Value, 0f, 10f, out var strength):
                c.PluginUiBackgroundBlurStrength = strength;
                break;
            case "reshadeHandlingMode" when prop.Value.ValueKind == JsonValueKind.String &&
                                            Enum.TryParse<ReShadeHandlingMode>(prop.Value.GetString(), out var rsh):
                c.ReShadeHandlingMode = rsh;
                break;
        }
    }

    private void ApplyScaleAndUIFlags(DalamudConfiguration c, float? nextScale, bool syncUIFlags)
    {
        if (nextScale is { } s)
        {
            ImGui.GetIO().FontGlobalScale = s;
            this.interfaceManager.RebuildFonts();
            this.interfaceManager.InvokeGlobalScaleChanged();
            this.webViewManager.NotifyThemeChanged();
        }

        if (!syncUIFlags)
            return;

        if (c.IsDocking)
            ImGui.GetIO().ConfigFlags |= ImGuiConfigFlags.DockingEnable;
        else
            ImGui.GetIO().ConfigFlags &= ~ImGuiConfigFlags.DockingEnable;

        if (c.IsGamepadNavigationEnabled)
        {
            ImGui.GetIO().BackendFlags |= ImGuiBackendFlags.HasGamepad;
            ImGui.GetIO().ConfigFlags  |= ImGuiConfigFlags.NavEnableSetMousePos;
            return;
        }

        ImGui.GetIO().BackendFlags &= ~ImGuiBackendFlags.HasGamepad;
        ImGui.GetIO().ConfigFlags  &= ~ImGuiConfigFlags.NavEnableSetMousePos;
        var gs = Service<GamepadState>.GetNullable();
        if (gs is not null)
            gs.EnableGamepadNav = false;
    }

    private void ApplyImmersiveMode(bool enabled)
    {
        try
        {
            if (enabled)
                this.interfaceManager.SetImmersiveModeFromSystemTheme();
            else
                this.interfaceManager.SetImmersiveMode(false);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Could not toggle immersive mode");
        }
    }

    private static IReadOnlyList<HubContracts.DtrEntryDto> BuildDtrEntries(DalamudConfiguration c, DtrBar? dtrBar)
    {
        if (dtrBar is null || c.DtrOrder is null)
            return Array.Empty<HubContracts.DtrEntryDto>();

        var ignore = c.DtrIgnore ?? [];
        return c.DtrOrder
                .Where(dtrBar.HasEntry)
                .Select(title => new HubContracts.DtrEntryDto(title, !ignore.Contains(title)))
                .ToArray();
    }
}
