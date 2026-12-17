using System;
using System.Collections.Generic;
using System.IO;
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
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.ReShadeHandling;
using Dalamud.Interface.Style;
using Dalamud.Interface.WebView.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.AutoUpdate;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Services;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Manages unified Hub settings read/write mutations and About environment snapshots.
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
    }

    public HubContracts.HubSettingsSnapshot BuildSettingsSnapshot()
    {
        var dtrBar     = Service<DtrBar>.GetNullable();
        var repos      = this.BuildRepoDtos();
        var devLocs    = this.configuration.DevPluginLoadLocations
                             .Select(d => new HubContracts.DevLocationDto(d.Path, d.IsEnabled))
                             .ToArray();
        var dtrEntries = BuildDtrEntries(this.configuration, dtrBar);
        var theme      = (this.configuration.WebUiTheme
                          ?? WebUiThemeConfig.CreatePreset(WebUiThemeConfig.PresetDefault)).Clone();
        theme.Normalize();

        return new HubContracts.HubSettingsSnapshot(
            General: this.BuildGeneralSettingsDto(),
            Look: this.BuildLookSettingsDto(),
            Theme: new HubContracts.WebUiThemeDto(
                PresetId: theme.PresetId,
                Accent: theme.Accent,
                SurfaceAcrylic: theme.SurfaceAcrylic,
                SurfaceGaussian: theme.SurfaceGaussian,
                TextColor: theme.TextColor,
                BorderColor: theme.BorderColor,
                RadiusPx: theme.RadiusPx,
                BlurScale: theme.BlurScale,
                SyncToImGui: theme.SyncToImGui,
                CssExport: theme.ToCssBlock()),
            Plugins: new HubContracts.PluginSettingsDto(
                DoPluginTest: this.configuration.DoPluginTest,
                UseSoilPluginManager: this.configuration.UseSoilPluginManager,
                ProfilesEnabled: this.configuration.ProfilesEnabled,
                AutoUpdateBehavior: (this.configuration.AutoUpdateBehavior ?? AutoUpdateBehavior.None).ToString(),
                UpdateDisabledPlugins: this.configuration.UpdateDisabledPlugins,
                UpdateDisabledPluginsOnManualUpdate: this.configuration.UpdateDisabledPluginsOnManualUpdate,
                SendUpdateNotificationToChat: this.configuration.SendUpdateNotificationToChat,
                CheckPeriodicallyForUpdates: this.configuration.CheckPeriodicallyForUpdates,
                Repos: repos,
                DevLocations: devLocs),
            Dtr: new HubContracts.DtrSettingsDto(
                Entries: dtrEntries,
                Spacing: this.configuration.DtrSpacing,
                SwapDirection: this.configuration.DtrSwapDirection),
            Experimental: new HubContracts.ExperimentalSettingsDto(
                DevMode: this.configuration.DevMode ?? false,
                McpPort: this.configuration.MCPPort,
                McpRunning: MCPRuntime.IsRunning,
                McpError: MCPRuntime.LastError,
                BackgroundBlurStrength: this.configuration.PluginUiBackgroundBlurStrength,
                ReshadeHandlingMode: this.configuration.ReShadeHandlingMode.ToString(),
                ReshadeModes: Enum.GetNames<ReShadeHandlingMode>()));
    }

    private HubContracts.GeneralSettingsDto BuildGeneralSettingsDto()
    {
        var languages = Localization.ApplicableLangCodes
                                    .Prepend("en")
                                    .Distinct(StringComparer.OrdinalIgnoreCase)
                                    .ToArray();
        var chatTypes = Enum.GetNames<XivChatType>();

        return new HubContracts.GeneralSettingsDto(
            Language: this.configuration.LanguageOverride,
            AvailableLanguages: languages,
            GeneralChatType: this.configuration.GeneralChatType.ToString(),
            AvailableChatTypes: chatTypes,
            WaitForPluginsOnLoad: this.configuration.IsResumeGameAfterPluginLoad,
            DutyFinderTaskbarFlash: this.configuration.DutyFinderTaskbarFlash,
            DutyFinderChatMessage: this.configuration.DutyFinderChatMessage,
            PrintDalamudWelcomeMsg: this.configuration.PrintDalamudWelcomeMsg,
            PrintPluginsWelcomeMsg: this.configuration.PrintPluginsWelcomeMsg,
            DoButtonsSystemMenu: this.configuration.DoButtonsSystemMenu,
            IsMbCollect: this.configuration.IsMbCollect);
    }

    private HubContracts.LookSettingsDto BuildLookSettingsDto() =>
        new(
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
            UseLegacyUi: this.configuration.UseLegacyUi);

    private HubContracts.PluginRepoDto[] BuildRepoDtos()
    {
        var pluginManager = Service<PluginManager>.GetNullable();
        Dictionary<string, PluginRepository>?            repoMap         = null;
        Dictionary<string, (int Installed, int Enabled)>? installedByRepo = null;

        if (pluginManager is not null)
        {
            using (pluginManager.GetSyncScope())
            {
                repoMap = pluginManager.Repos
                                       .GroupBy(pr => pr.PluginMasterUrl.Trim(), StringComparer.OrdinalIgnoreCase)
                                       .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

                installedByRepo = new Dictionary<string, (int Installed, int Enabled)>(
                    StringComparer.OrdinalIgnoreCase);
                foreach (var p in pluginManager.InstalledPlugins)
                {
                    if (p.IsDev)
                        continue;

                    var repoUrl = p.Manifest?.InstalledFromUrl?.Trim();
                    if (string.IsNullOrEmpty(repoUrl))
                        continue;

                    installedByRepo.TryGetValue(repoUrl, out var cur);
                    installedByRepo[repoUrl] = (cur.Installed + 1, cur.Enabled + (p.IsLoaded ? 1 : 0));
                }
            }
        }

        return this.configuration.RepoList
                   .Select(r =>
                   {
                       var urlKey = r.Url.Trim();
                       PluginRepository? matchedRepo = null;
                       repoMap?.TryGetValue(urlKey, out matchedRepo);
                       (int Installed, int Enabled) counts = default;
                       installedByRepo?.TryGetValue(urlKey, out counts);

                       var state     = !r.IsEnabled ? "Disabled" : matchedRepo?.State.ToString() ?? "Unknown";
                       var isCustom  = !string.Equals(
                           r.Url,
                           PluginRepository.DEFAULT_SOIL_REPO_URL,
                           StringComparison.OrdinalIgnoreCase);
                       var totalCount = r.IsEnabled ? matchedRepo?.PluginMaster.Count ?? 0 : 0;

                       return new HubContracts.PluginRepoDto(
                           r.Url,
                           r.IsEnabled,
                           isCustom,
                           state,
                           counts.Enabled,
                           counts.Installed,
                           totalCount);
                   })
                   .ToArray();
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

        return new HubContracts.HubAboutSnapshot(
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
            InstalledPluginAuthors: authorSet.Take(60).ToArray());
    }

    public void PatchSettings(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object)
            return;

        var cloned = payload.Clone();
        this.framework.RunOnTick(() => this.PatchSettingsOnMainThread(cloned));
    }

    private void PatchSettingsOnMainThread(JsonElement payload)
    {
        var c           = this.configuration;
        var reloadRepos = false;
        var syncUiFlags = false;
        float? nextScale = null;

        foreach (var prop in payload.EnumerateObject())
        {
            if (this.TryApplyGeneralPatch(c, prop))
                continue;

            if (this.TryApplyLookPatch(c, prop, ref syncUiFlags, ref nextScale))
                continue;

            if (TryApplyPluginAndDtrPatch(c, prop, ref reloadRepos))
                continue;

            TryApplyExperimentalPatch(c, prop);
        }

        c.QueueSave();
        this.ApplyScaleAndUiFlags(c, nextScale, syncUiFlags);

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
            ["openInstalledByDefault"]          = (c, v) => c.PluginInstallerOpen = v
                                                                ? PluginInstallerOpenKind.InstalledPlugins
                                                                : PluginInstallerOpenKind.AllPlugins,
            ["reduceMotions"]                   = (c, v) => c.ReduceMotions = v,
            ["allowSeasonalEvents"]             = (c, v) => c.AllowSeasonalEvents = v,
            ["autoExitGamepadNavigation"]       = (c, v) => c.AutoExitGamepadNavigation = v,
            ["useLegacyUi"]                     = (c, v) => c.UseLegacyUi = v,
        };

    private static readonly Dictionary<string, Action<DalamudConfiguration, bool>> PluginBoolSetters =
        new(StringComparer.Ordinal)
        {
            ["profilesEnabled"]                    = (c, v) => c.ProfilesEnabled = v,
            ["updateDisabledPlugins"]              = (c, v) => c.UpdateDisabledPlugins = v,
            ["updateDisabledPluginsOnManualUpdate"] = (c, v) => c.UpdateDisabledPluginsOnManualUpdate = v,
            ["sendUpdateNotificationToChat"]       = (c, v) => c.SendUpdateNotificationToChat = v,
            ["checkPeriodicallyForUpdates"]        = (c, v) => c.CheckPeriodicallyForUpdates = v,
            ["dtrSwapDirection"]                   = (c, v) => c.DtrSwapDirection = v,
        };

    private bool TryApplyGeneralPatch(DalamudConfiguration c, JsonProperty prop)
    {
        if (GeneralBoolSetters.TryGetValue(prop.Name, out var setter) && TryReadBool(prop.Value, out var bv))
        {
            setter(c, bv);
            return true;
        }

        if (prop.Name == "language")
        {
            var lang = prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() : null;
            var pref = string.IsNullOrWhiteSpace(lang) || lang == "default" ? null : lang;
            this.localization.ApplyLanguagePreference(c, pref);
            return true;
        }

        if (prop.Name == "generalChatType" &&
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
        ref bool             syncUiFlags,
        ref float?           nextScale
    )
    {
        if (LookBoolSetters.TryGetValue(prop.Name, out var setter) && TryReadBool(prop.Value, out var bv))
        {
            setter(c, bv);
            return true;
        }

        switch (prop.Name)
        {
            case "globalUiScale" when TryReadClampedFloat(prop.Value, 0.8f, 3.0f, out var clampedScale):
                c.GlobalUiScale = clampedScale;
                nextScale       = clampedScale;
                return true;
            case "windowIsImmersive" when TryReadBool(prop.Value, out var immersive):
                c.WindowIsImmersive = immersive;
                this.ApplyImmersiveMode(immersive);
                return true;
            case "isDocking" when TryReadBool(prop.Value, out var docking):
                c.IsDocking = docking;
                syncUiFlags = true;
                return true;
            case "imeStateIndicatorOpacity" when TryReadClampedFloat(prop.Value, 0f, 1f, out var opacity):
                c.ImeStateIndicatorOpacity = opacity;
                return true;
            case "enableGamepadNav" when TryReadBool(prop.Value, out var gamepadNav):
                c.IsGamepadNavigationEnabled = gamepadNav;
                syncUiFlags                  = true;
                return true;
            default:
                return false;
        }
    }

    private static bool TryApplyPluginAndDtrPatch(DalamudConfiguration c, JsonProperty prop, ref bool reloadRepos)
    {
        if (PluginBoolSetters.TryGetValue(prop.Name, out var setter) && TryReadBool(prop.Value, out var bv))
        {
            setter(c, bv);
            return true;
        }

        switch (prop.Name)
        {
            case "doPluginTest" when TryReadBool(prop.Value, out var v):
                c.DoPluginTest = v;
                reloadRepos    = true;
                return true;
            case "useSoilPluginManager" when TryReadBool(prop.Value, out var v):
                c.UseSoilPluginManager = v;
                reloadRepos            = true;
                return true;
            case "autoUpdateBehavior" when prop.Value.ValueKind == JsonValueKind.String &&
                                           Enum.TryParse<AutoUpdateBehavior>(prop.Value.GetString(), out var aub):
                c.AutoUpdateBehavior = aub;
                return true;
            case "dtrSpacing" when TryReadClampedInt(prop.Value, 0, 100, out var spacing):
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
            case "devMode" when TryReadBool(prop.Value, out var v):
                c.DevMode = v;
                break;
            case "mcpPort" when TryReadClampedInt(prop.Value, 0, 65535, out var port):
                c.MCPPort = port;
                break;
            case "backgroundBlurStrength" when TryReadClampedFloat(prop.Value, 0f, 10f, out var strength):
                c.PluginUiBackgroundBlurStrength = strength;
                break;
            case "reshadeHandlingMode" when prop.Value.ValueKind == JsonValueKind.String &&
                                            Enum.TryParse<ReShadeHandlingMode>(prop.Value.GetString(), out var rsh):
                c.ReShadeHandlingMode = rsh;
                break;
        }
    }

    private void ApplyScaleAndUiFlags(DalamudConfiguration c, float? nextScale, bool syncUiFlags)
    {
        if (nextScale is { } s)
        {
            ImGui.GetIO().FontGlobalScale = s;
            this.interfaceManager.RebuildFonts();
            this.interfaceManager.InvokeGlobalScaleChanged();
            this.webViewManager.NotifyThemeChanged();
        }

        if (!syncUiFlags)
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

    private static bool TryReadBool(JsonElement value, out bool result)
    {
        if (value.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            result = value.GetBoolean();
            return true;
        }

        result = false;
        return false;
    }

    private static bool TryReadClampedFloat(JsonElement value, float min, float max, out float result)
    {
        if (value.ValueKind == JsonValueKind.Number &&
            value.TryGetSingle(out var raw) &&
            float.IsFinite(raw))
        {
            result = Math.Clamp(raw, min, max);
            return true;
        }

        result = 0f;
        return false;
    }

    private static bool TryReadClampedInt(JsonElement value, int min, int max, out int result)
    {
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var raw))
        {
            result = Math.Clamp(raw, min, max);
            return true;
        }

        result = 0;
        return false;
    }

    public void MutateRepo(string action, string url, bool? isEnabled)
    {
        var trimmed = url.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            return;

        if (string.Equals(action, "add", StringComparison.Ordinal) && !WebUiBridgeJson.IsSafeHttpUrl(trimmed))
            return;

        this.framework.RunOnTick(() =>
        {
            switch (action)
            {
                case "add":
                    if (this.configuration.RepoList.Any(
                            r => string.Equals(r.Url, trimmed, StringComparison.OrdinalIgnoreCase)))
                        return;
                    this.configuration.RepoList.Add(new PluginRepoSettings { Url = trimmed, IsEnabled = true });
                    break;
                case "remove":
                    this.configuration.RepoList.RemoveAll(
                        r => string.Equals(r.Url, trimmed, StringComparison.OrdinalIgnoreCase));
                    break;
                case "toggle" when isEnabled.HasValue:
                    var target = this.configuration.RepoList.FirstOrDefault(
                        r => string.Equals(r.Url, trimmed, StringComparison.OrdinalIgnoreCase));
                    if (target is null)
                        return;
                    target.IsEnabled = isEnabled.Value;
                    break;
                case "retry":
                    var pm = Service<PluginManager>.GetNullable();
                    var existing = pm?.Repos?.FirstOrDefault(
                        r => string.Equals(r.PluginMasterUrl, trimmed, StringComparison.OrdinalIgnoreCase));
                    if (pm is not null && existing is not null && existing.IsEnabled)
                    {
                        _ = pm.ReloadRepoAsync(existing);
                        this.onChanged();
                        return;
                    }

                    break;
                default:
                    return;
            }

            this.configuration.QueueSave();
            _ = Service<PluginManager>.GetNullable()?.SetPluginReposFromConfigAsync(true);
            this.onChanged();
        });
    }

    public void MutateDevLocation(string action, string path, bool? isEnabled)
    {
        var trimmed = path.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            return;

        this.framework.RunOnTick(() =>
        {
            switch (action)
            {
                case "add":
                    if (!File.Exists(trimmed) && !Directory.Exists(trimmed))
                        return;
                    if (this.configuration.DevPluginLoadLocations.Any(
                            d => string.Equals(d.Path, trimmed, StringComparison.OrdinalIgnoreCase)))
                        return;
                    this.configuration.DevPluginLoadLocations.Add(
                        new DevPluginLocationSettings { Path = trimmed, IsEnabled = true });
                    break;
                case "remove":
                    this.configuration.DevPluginLoadLocations.RemoveAll(
                        d => string.Equals(d.Path, trimmed, StringComparison.OrdinalIgnoreCase));
                    break;
                case "toggle" when isEnabled.HasValue:
                    var target = this.configuration.DevPluginLoadLocations.FirstOrDefault(
                        d => string.Equals(d.Path, trimmed, StringComparison.OrdinalIgnoreCase));
                    if (target is null)
                        return;
                    target.IsEnabled = isEnabled.Value;
                    break;
                default:
                    return;
            }

            this.configuration.QueueSave();
            _ = Service<PluginManager>.GetNullable()?.ScanDevPluginsAsync();
            this.onChanged();
        });
    }

    public void MutateDtr(string action, string title, bool? visible)
    {
        this.framework.RunOnTick(() =>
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
        });
    }

    public void ApplyThemePreset(string presetId)
    {
        this.framework.RunOnTick(() =>
        {
            var next = WebUiThemeConfig.CreatePreset(presetId);
            next.SyncToImGui = this.configuration.WebUiTheme?.SyncToImGui ?? true;
            this.CommitThemeChangeOnMainThread(next, applyToImGui: true, save: true, syncToggleChanged: false);
        });
    }

    public void UpdateTheme(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object)
            return;

        var cloned = payload.Clone();
        this.framework.RunOnTick(() => this.UpdateThemeOnMainThread(cloned));
    }

    private void UpdateThemeOnMainThread(JsonElement payload)
    {
        var fallback      = WebUiThemeConfig.CreatePreset(WebUiThemeConfig.PresetDefault);
        var current       = this.configuration.WebUiTheme ?? fallback;
        var wasSync       = current.SyncToImGui;
        var next          = current.Clone();
        var visualChanged = false;
        var commit        = WebUiBridgeJson.ReadBool(payload, "commit") ?? true;

        foreach (var prop in payload.EnumerateObject())
            visualChanged |= ApplyThemeProperty(next, prop);

        if (visualChanged)
            next.PresetId = WebUiThemeConfig.PresetCustom;

        this.CommitThemeChangeOnMainThread(
            next,
            applyToImGui: true,
            save: commit,
            syncToggleChanged: wasSync != next.SyncToImGui);
    }

    private static bool ApplyThemeProperty(WebUiThemeConfig next, JsonProperty prop)
    {
        switch (prop.Name)
        {
            case "accent" when prop.Value.ValueKind == JsonValueKind.String:
                next.Accent = prop.Value.GetString() ?? next.Accent;
                return true;
            case "surfaceAcrylic" when prop.Value.ValueKind == JsonValueKind.String:
                next.SurfaceAcrylic = prop.Value.GetString() ?? next.SurfaceAcrylic;
                return true;
            case "surfaceGaussian" when prop.Value.ValueKind == JsonValueKind.String:
                next.SurfaceGaussian = prop.Value.GetString() ?? next.SurfaceGaussian;
                return true;
            case "textColor" when prop.Value.ValueKind == JsonValueKind.String:
                next.TextColor = prop.Value.GetString() ?? next.TextColor;
                return true;
            case "borderColor" when prop.Value.ValueKind == JsonValueKind.String:
                next.BorderColor = prop.Value.GetString() ?? next.BorderColor;
                return true;
            case "radiusPx" when TryReadClampedFloat(prop.Value, 0f, 32f, out var rVal):
                next.RadiusPx = rVal;
                return true;
            case "blurScale" when TryReadClampedFloat(prop.Value, 0f, 2f, out var bVal):
                next.BlurScale = bVal;
                return true;
            case "syncToImGui" when TryReadBool(prop.Value, out var sync):
                next.SyncToImGui = sync;
                return false;
            default:
                return false;
        }
    }

    public bool ImportThemeCss(string rawText)
    {
        var fallback = WebUiThemeConfig.CreatePreset(WebUiThemeConfig.PresetDefault);
        var check    = (this.configuration.WebUiTheme ?? fallback).Clone();
        if (!check.TryApplyCssOrJson(rawText))
            return false;

        this.framework.RunOnTick(() =>
        {
            var next = (this.configuration.WebUiTheme ?? fallback).Clone();
            if (next.TryApplyCssOrJson(rawText))
                this.CommitThemeChangeOnMainThread(next, applyToImGui: true, save: true, syncToggleChanged: false);
        });
        return true;
    }

    public void ExtractThemeFromImGui()
    {
        this.framework.RunOnTick(() =>
        {
            var extracted = WebUiThemeConfig.ExtractFromImGuiStyle();
            extracted.SyncToImGui = this.configuration.WebUiTheme?.SyncToImGui ?? true;
            this.CommitThemeChangeOnMainThread(extracted, applyToImGui: false, save: true, syncToggleChanged: false);
        });
    }

    public void ResetTheme()
    {
        this.framework.RunOnTick(() =>
            this.CommitThemeChangeOnMainThread(
                WebUiThemeConfig.CreatePreset(WebUiThemeConfig.PresetDefault),
                applyToImGui: true,
                save: true,
                syncToggleChanged: false));
    }

    private void CommitThemeChangeOnMainThread
    (
        WebUiThemeConfig next,
        bool             applyToImGui,
        bool             save,
        bool             syncToggleChanged
    )
    {
        next.Normalize();
        this.configuration.WebUiTheme = next;
        if (save)
            this.configuration.QueueSave();
        this.webViewManager.NotifyThemeChanged();
        if (applyToImGui && next.SyncToImGui)
        {
            next.ApplyToImGuiStyle();
        }
        else if (syncToggleChanged && !next.SyncToImGui)
        {
            var baseStyle = this.configuration.SavedStyles
                                ?.FirstOrDefault(x => x.Name == this.configuration.ChosenStyle)
                            ?? StyleModelV1.DalamudStandard;
            baseStyle.Apply();
            this.interfaceManager.InvokeStyleChanged();
        }

        this.onChanged();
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
