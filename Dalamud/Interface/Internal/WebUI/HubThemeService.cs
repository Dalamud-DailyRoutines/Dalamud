using System;
using System.Linq;
using System.Text.Json;

using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Interface.Style;
using Dalamud.Interface.WebView.Internal;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Manages CSS-token WebUI theme presets, CSS/JSON import, and bidirectional ImGui style projection.
/// </summary>
internal sealed class HubThemeService
{
    private readonly DalamudConfiguration configuration;
    private readonly InterfaceManager     interfaceManager;
    private readonly WebViewManager       webViewManager;
    private readonly Framework            framework;
    private readonly Action               onChanged;

    public HubThemeService
    (
        DalamudConfiguration configuration,
        InterfaceManager     interfaceManager,
        WebViewManager       webViewManager,
        Framework            framework,
        Action               onChanged
    )
    {
        this.configuration    = configuration;
        this.interfaceManager = interfaceManager;
        this.webViewManager   = webViewManager;
        this.framework        = framework;
        this.onChanged        = onChanged;
    }

    public HubContracts.WebUIThemeDto BuildThemeDto()
    {
        var theme = (this.configuration.WebUITheme
                     ?? WebUIThemeConfig.CreatePreset(WebUIThemeConfig.PresetDefault)).Clone();
        theme.Normalize();

        return new HubContracts.WebUIThemeDto(
            PresetId: theme.PresetId,
            Accent: theme.Accent,
            SurfaceAcrylic: theme.SurfaceAcrylic,
            SurfaceGaussian: theme.SurfaceGaussian,
            TextColor: theme.TextColor,
            BorderColor: theme.BorderColor,
            RadiusPx: theme.RadiusPx,
            BlurScale: theme.BlurScale,
            SyncToImGui: theme.SyncToImGui,
            CssExport: theme.ToCssBlock());
    }

    public void ApplyThemePreset(string presetId)
    {
        this.framework.RunOnTick(() =>
        {
            var next = WebUIThemeConfig.CreatePreset(presetId);
            next.SyncToImGui = this.configuration.WebUITheme?.SyncToImGui ?? true;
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

    public bool ImportThemeCss(string rawText)
    {
        var fallback = WebUIThemeConfig.CreatePreset(WebUIThemeConfig.PresetDefault);
        var check    = (this.configuration.WebUITheme ?? fallback).Clone();
        if (!check.TryApplyCssOrJson(rawText))
            return false;

        this.framework.RunOnTick(() =>
        {
            var next = (this.configuration.WebUITheme ?? fallback).Clone();
            if (next.TryApplyCssOrJson(rawText))
                this.CommitThemeChangeOnMainThread(next, applyToImGui: true, save: true, syncToggleChanged: false);
        });
        return true;
    }

    public void ExtractThemeFromImGui()
    {
        this.framework.RunOnTick(() =>
        {
            var extracted = WebUIThemeConfig.ExtractFromImGuiStyle();
            extracted.SyncToImGui = this.configuration.WebUITheme?.SyncToImGui ?? true;
            this.CommitThemeChangeOnMainThread(extracted, applyToImGui: false, save: true, syncToggleChanged: false);
        });
    }

    public void ResetTheme()
    {
        this.framework.RunOnTick(() =>
            this.CommitThemeChangeOnMainThread(
                WebUIThemeConfig.CreatePreset(WebUIThemeConfig.PresetDefault),
                applyToImGui: true,
                save: true,
                syncToggleChanged: false));
    }

    private void UpdateThemeOnMainThread(JsonElement payload)
    {
        var fallback      = WebUIThemeConfig.CreatePreset(WebUIThemeConfig.PresetDefault);
        var current       = this.configuration.WebUITheme ?? fallback;
        var wasSync       = current.SyncToImGui;
        var next          = current.Clone();
        var visualChanged = false;
        var commit        = WebUIBridgeJson.ReadBool(payload, "commit") ?? true;

        foreach (var prop in payload.EnumerateObject())
            visualChanged |= ApplyThemeProperty(next, prop);

        if (visualChanged)
            next.PresetId = WebUIThemeConfig.PresetCustom;

        this.CommitThemeChangeOnMainThread(
            next,
            applyToImGui: true,
            save: commit,
            syncToggleChanged: wasSync != next.SyncToImGui);
    }

    private static bool ApplyThemeProperty(WebUIThemeConfig next, JsonProperty prop)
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
            case "radiusPx" when WebUIBridgeJson.TryReadClampedFloat(prop.Value, 0f, 32f, out var rVal):
                next.RadiusPx = rVal;
                return true;
            case "blurScale" when WebUIBridgeJson.TryReadClampedFloat(prop.Value, 0f, 2f, out var bVal):
                next.BlurScale = bVal;
                return true;
            case "syncToImGui" when WebUIBridgeJson.TryReadBool(prop.Value, out var sync):
                next.SyncToImGui = sync;
                return false;
            default:
                return false;
        }
    }

    private void CommitThemeChangeOnMainThread
    (
        WebUIThemeConfig next,
        bool             applyToImGui,
        bool             save,
        bool             syncToggleChanged
    )
    {
        next.Normalize();
        this.configuration.WebUITheme = next;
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
}
