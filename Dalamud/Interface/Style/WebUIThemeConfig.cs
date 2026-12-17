using System;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal;
using Dalamud.Interface.Windowing;
using Dalamud.Utility;

namespace Dalamud.Interface.Style;

/// <summary>
/// Authoritative CSS-token WebUI theme configuration projected onto WebViews and optionally onto ImGui plugins.
/// </summary>
internal sealed partial class WebUIThemeConfig
{
    public const string PresetDefault  = "default";
    public const string PresetMidnight = "midnight";
    public const string PresetRose     = "rose";
    public const string PresetEmerald  = "emerald";
    public const string PresetLight    = "light";
    public const string PresetCustom   = "custom";

    public string PresetID { get; set; } = PresetDefault;

    public string Accent { get; set; } = "#3b78e7";

    public string SurfaceAcrylic { get; set; } = "rgba(18, 20, 28, 0.76)";

    public string SurfaceGaussian { get; set; } = "rgba(20, 24, 34, 0.68)";

    public string TextColor { get; set; } = "#f4f6fb";

    public string BorderColor { get; set; } = "rgba(255, 255, 255, 0.18)";

    public float RadiusPx { get; set; } = 14f;

    public float BlurScale { get; set; } = 1f;

    public bool SyncToImGui { get; set; }

    public static WebUIThemeConfig CreatePreset(string? presetId) =>
        presetId?.Trim().ToLowerInvariant() switch
        {
            PresetMidnight => new WebUIThemeConfig
            {
                PresetID        = PresetMidnight,
                Accent          = "#7c6cf2",
                SurfaceAcrylic  = "rgba(11, 13, 24, 0.80)",
                SurfaceGaussian = "rgba(16, 19, 34, 0.72)",
                TextColor       = "#eef1ff",
                BorderColor     = "rgba(164, 178, 255, 0.2)",
                RadiusPx        = 14f,
                BlurScale       = 1.5f,
                SyncToImGui     = true,
            },
            PresetRose => new WebUIThemeConfig
            {
                PresetID        = PresetRose,
                Accent          = "#d85c79",
                SurfaceAcrylic  = "rgba(26, 16, 24, 0.78)",
                SurfaceGaussian = "rgba(36, 22, 32, 0.70)",
                TextColor       = "#fdf2f6",
                BorderColor     = "rgba(255, 190, 210, 0.22)",
                RadiusPx        = 14f,
                BlurScale       = 1.5f,
                SyncToImGui     = true,
            },
            PresetEmerald => new WebUIThemeConfig
            {
                PresetID        = PresetEmerald,
                Accent          = "#10b981",
                SurfaceAcrylic  = "rgba(12, 24, 22, 0.78)",
                SurfaceGaussian = "rgba(18, 34, 30, 0.70)",
                TextColor       = "#ecfdf5",
                BorderColor     = "rgba(110, 231, 183, 0.2)",
                RadiusPx        = 14f,
                BlurScale       = 1.5f,
                SyncToImGui     = true,
            },
            PresetLight => new WebUIThemeConfig
            {
                PresetID        = PresetLight,
                Accent          = "#2563eb",
                SurfaceAcrylic  = "rgba(244, 246, 252, 0.88)",
                SurfaceGaussian = "rgba(248, 250, 255, 0.82)",
                TextColor       = "#111827",
                BorderColor     = "rgba(15, 23, 42, 0.16)",
                RadiusPx        = 14f,
                BlurScale       = 1.5f,
                SyncToImGui     = true,
            },
            _ => new WebUIThemeConfig(),
        };

    public WebUIThemeConfig Clone() => new()
    {
        PresetID        = this.PresetID,
        Accent          = this.Accent,
        SurfaceAcrylic  = this.SurfaceAcrylic,
        SurfaceGaussian = this.SurfaceGaussian,
        TextColor       = this.TextColor,
        BorderColor     = this.BorderColor,
        RadiusPx        = this.RadiusPx,
        BlurScale       = this.BlurScale,
        SyncToImGui     = this.SyncToImGui,
    };

    public void Normalize()
    {
        this.Accent          = NormalizeColorOrFallback(this.Accent,          "#3b78e7");
        this.SurfaceAcrylic  = NormalizeColorOrFallback(this.SurfaceAcrylic,  "rgba(18, 20, 28, 0.76)");
        this.SurfaceGaussian = NormalizeColorOrFallback(this.SurfaceGaussian, "rgba(20, 24, 34, 0.68)");
        this.TextColor       = NormalizeColorOrFallback(this.TextColor,       "#f4f6fb");
        this.BorderColor     = NormalizeColorOrFallback(this.BorderColor,     "rgba(255, 255, 255, 0.18)");
        this.RadiusPx = Math.Clamp
        (
            float.IsFinite(this.RadiusPx) ?
                this.RadiusPx :
                14f,
            4f,
            24f
        );
        this.BlurScale = Math.Clamp
        (
            float.IsFinite(this.BlurScale) ?
                this.BlurScale :
                1f,
            0f,
            2f
        );
        if (string.IsNullOrWhiteSpace(this.PresetID))
            this.PresetID = PresetCustom;

        // upgrade legacy low-opacity preset defaults without altering user custom presets
        if (this.PresetID        == PresetDefault            &&
            this.SurfaceAcrylic  == "rgba(18, 20, 28, 0.56)" &&
            this.SurfaceGaussian == "rgba(24, 28, 40, 0.34)")
        {
            this.SurfaceAcrylic  = "rgba(18, 20, 28, 0.76)";
            this.SurfaceGaussian = "rgba(20, 24, 34, 0.68)";
        }
        else if (this.PresetID        == PresetLight                 &&
                 this.SurfaceAcrylic  == "rgba(244, 246, 252, 0.78)" &&
                 this.SurfaceGaussian == "rgba(250, 251, 255, 0.66)")
        {
            this.SurfaceAcrylic  = "rgba(244, 246, 252, 0.88)";
            this.SurfaceGaussian = "rgba(248, 250, 255, 0.82)";
        }
    }

    public string ToCssBlock()
    {
        var sb = new StringBuilder();
        sb.AppendLine(":root {");
        sb.AppendLine($"  --ui-accent: {this.Accent};");
        sb.AppendLine($"  --ui-surface-acrylic: {this.SurfaceAcrylic};");
        sb.AppendLine($"  --ui-surface-gaussian: {this.SurfaceGaussian};");
        sb.AppendLine($"  --ui-text: {this.TextColor};");
        sb.AppendLine($"  --ui-border: {this.BorderColor};");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"  --ui-radius-shell: {this.RadiusPx:0.##}px;"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"  --ui-blur-scale: {this.BlurScale:0.##};"));
        sb.AppendLine("}");
        return sb.ToString().TrimEnd();
    }

    public bool TryApplyCssOrJson(string rawText)
    {
        if (string.IsNullOrWhiteSpace(rawText))
            return false;

        var trimmed  = rawText.Trim();
        var stripped = CssCommentRegex().Replace(trimmed, string.Empty);
        if (ContainsForbiddenCssDirective(stripped))
            return false;

        var updated = trimmed.StartsWith('{') ?
                          this.TryApplyJsonTheme(trimmed) :
                          this.TryApplyCssVars(stripped);

        if (!updated)
            return false;

        this.PresetID = PresetCustom;
        this.Normalize();
        return true;
    }

    private bool TryApplyJsonTheme(string trimmed)
    {
        try
        {
            using var doc     = JsonDocument.Parse(trimmed);
            var       root    = doc.RootElement;
            var       updated = false;

            if (TryGetValidJsonColor(root, "accent", out var accent))
            {
                this.Accent = accent;
                updated     = true;
            }

            if (TryGetValidJsonColor(root, "surfaceAcrylic", out var sa))
            {
                this.SurfaceAcrylic = sa;
                updated             = true;
            }

            if (TryGetValidJsonColor(root, "surfaceGaussian", out var sg))
            {
                this.SurfaceGaussian = sg;
                updated              = true;
            }

            if (TryGetValidJsonColor(root, "textColor", out var tc))
            {
                this.TextColor = tc;
                updated        = true;
            }

            if (TryGetValidJsonColor(root, "borderColor", out var bc))
            {
                this.BorderColor = bc;
                updated          = true;
            }

            if (TryGetJsonFloat(root, "radiusPx", out var rv))
            {
                this.RadiusPx = rv;
                updated       = true;
            }

            if (TryGetJsonFloat(root, "blurScale", out var bv))
            {
                this.BlurScale = bv;
                updated        = true;
            }

            return updated;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private bool TryApplyCssVars(string stripped)
    {
        var updated = false;

        foreach (Match match in CssVarRegex().Matches(stripped))
        {
            var key = match.Groups[1].Value.ToLowerInvariant();
            var val = match.Groups[2].Value.Trim();
            if (ContainsUnsafeCssChars(val))
                continue;

            updated |= this.ApplyCssVariable(key, val);
        }

        return updated;
    }

    private bool ApplyCssVariable(string key, string val)
    {
        switch (key)
        {
            case "--ui-accent" when TryCanonicalizeColor(val, out var accent):
                this.Accent = accent;
                return true;
            case "--ui-surface-acrylic" when TryCanonicalizeColor(val, out var sa):
                this.SurfaceAcrylic = sa;
                return true;
            case "--ui-surface-gaussian" when TryCanonicalizeColor(val, out var sg):
                this.SurfaceGaussian = sg;
                return true;
            case "--ui-text" when TryCanonicalizeColor(val, out var tc):
                this.TextColor = tc;
                return true;
            case "--ui-border" when TryCanonicalizeColor(val, out var bc):
                this.BorderColor = bc;
                return true;
            case "--ui-radius-shell":
                var radiusRaw = val.Replace("px", string.Empty, StringComparison.OrdinalIgnoreCase).Trim();

                if (TryParseFiniteFloat(radiusRaw, out var r))
                {
                    this.RadiusPx = r;
                    return true;
                }

                return false;
            case "--ui-blur-scale" when TryParseFiniteFloat(val, out var b):
                this.BlurScale = b;
                return true;
            default:
                return false;
        }
    }

    private static bool TryGetJsonFloat(JsonElement obj, string name, out float value)
    {
        if (obj.TryGetProperty(name, out var el) &&
            el.ValueKind == JsonValueKind.Number &&
            el.TryGetDouble(out var d)           &&
            double.IsFinite(d))
        {
            value = (float)d;
            return true;
        }

        value = 0f;
        return false;
    }

    private static bool TryParseFiniteFloat(string raw, out float value) =>
        float.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out value) && float.IsFinite(value);

    private sealed record DerivedThemePalette
    (
        string ColorScheme,
        string AccentHover,
        string AccentActive,
        string AccentSoft,
        string AccentGlow,
        string Header,
        string TextMuted,
        string SurfaceGlass,
        string SurfaceControl
    );

    private static DerivedThemePalette ComputePalette(Vector4 accent, Vector4 acrylic, Vector4 text)
    {
        var lum = (0.2126f * acrylic.X) + (0.7152f * acrylic.Y) + (0.0722f * acrylic.Z);
        var colorScheme = lum < 0.5f ?
                              "dark" :
                              "light";
        var textMuted = colorScheme == "light" ?
                            new Vector4
                            (
                                MathF.Min(1f, text.X + 0.22f),
                                MathF.Min(1f, text.Y + 0.24f),
                                MathF.Min(1f, text.Z + 0.28f),
                                0.86f
                            ) :
                            new Vector4
                            (
                                (text.X * 0.72f) + 0.12f,
                                (text.Y * 0.75f) + 0.12f,
                                (text.Z * 0.82f) + 0.12f,
                                0.88f
                            );

        return new DerivedThemePalette
        (
            ColorScheme: colorScheme,
            AccentHover: ToCssRgba(Lighten(accent, 0.14f)),
            AccentActive: ToCssRgba(Darken(accent, 0.12f)),
            AccentSoft: ToCssRgba(new Vector4(accent.X, accent.Y, accent.Z, 0.24f)),
            AccentGlow: ToCssRgba(new Vector4(accent.X, accent.Y, accent.Z, 0.45f)),
            Header: ToCssRgba(new Vector4(accent.X,     accent.Y, accent.Z, 0.36f)),
            TextMuted: ToCssRgba(textMuted),
            SurfaceGlass: colorScheme == "dark" ?
                              "rgba(255, 255, 255, 0.08)" :
                              "rgba(255, 255, 255, 0.55)",
            SurfaceControl: colorScheme == "dark" ?
                                "rgba(12, 15, 24, 0.52)" :
                                "rgba(255, 255, 255, 0.72)"
        );
    }

    public object BuildRuntimePayload(float scale, float fontSize, string? fontFamily = null)
    {
        this.Normalize();

        var accentVec  = ParseColor(this.Accent,         new Vector4(0.231f, 0.471f, 0.906f, 1f));
        var acrylicVec = ParseColor(this.SurfaceAcrylic, new Vector4(0.071f, 0.078f, 0.110f, 0.76f));
        var textVec    = ParseColor(this.TextColor,      new Vector4(0.957f, 0.965f, 0.984f, 1f));
        var palette    = ComputePalette(accentVec, acrylicVec, textVec);
        var ctrlRadius = MathF.Max(4f, MathF.Round(this.RadiusPx * 0.58f));

        return new
        {
            colorScheme     = palette.ColorScheme,
            windowBg        = this.SurfaceAcrylic,
            childBg         = this.SurfaceGaussian,
            text            = this.TextColor,
            textMuted       = palette.TextMuted,
            border          = this.BorderColor,
            accent          = this.Accent,
            accentHover     = palette.AccentHover,
            accentActive    = palette.AccentActive,
            accentSoft      = palette.AccentSoft,
            accentGlow      = palette.AccentGlow,
            surfaceAcrylic  = this.SurfaceAcrylic,
            surfaceGaussian = this.SurfaceGaussian,
            surfaceGlass    = palette.SurfaceGlass,
            surfaceControl  = palette.SurfaceControl,
            header          = palette.Header,
            frameBg         = palette.SurfaceControl,
            windowRounding  = MathF.Round(this.RadiusPx, 1),
            frameRounding   = ctrlRadius,
            radiusShell     = MathF.Round(this.RadiusPx, 1),
            radiusControl   = ctrlRadius,
            blurScale       = MathF.Round(this.BlurScale, 2),
            fontFamily      = fontFamily ?? string.Empty,
            scale,
            fontSize
        };
    }

    public unsafe void ApplyToImGuiStyle(bool invokeStyleChanged = true)
    {
        this.Normalize();

        var style = ImGui.GetStyle();
        if (style.Handle == null)
            return;

        var colors   = style.Colors;
        var accent   = ParseColor(this.Accent,          new Vector4(0.231f, 0.471f, 0.906f, 1f));
        var acrylic  = ParseColor(this.SurfaceAcrylic,  new Vector4(0.071f, 0.078f, 0.110f, 0.56f));
        var gaussian = ParseColor(this.SurfaceGaussian, new Vector4(0.094f, 0.110f, 0.157f, 0.34f));
        var text     = ParseColor(this.TextColor,       new Vector4(0.957f, 0.965f, 0.984f, 1f));
        var border   = ParseColor(this.BorderColor,     new Vector4(1f,     1f,     1f,     0.18f));
        var isDark   = ((0.2126f * acrylic.X) + (0.7152f * acrylic.Y) + (0.0722f * acrylic.Z)) < 0.5f;

        var winBg   = new Vector4(acrylic.X,  acrylic.Y,  acrylic.Z,  Math.Clamp(MathF.Max(acrylic.W,  0.88f), 0f, 1f));
        var childBg = new Vector4(gaussian.X, gaussian.Y, gaussian.Z, Math.Clamp(MathF.Max(gaussian.W, 0.58f), 0f, 1f));
        var popupBg = new Vector4(acrylic.X,  acrylic.Y,  acrylic.Z,  0.96f);
        var frameBg = isDark ?
                          new Vector4(acrylic.X + 0.06f, acrylic.Y + 0.07f, acrylic.Z + 0.10f, 0.85f) :
                          new Vector4(0.86f,             0.89f,             0.95f,             0.92f);

        colors[(int)ImGuiCol.Text]         = text;
        colors[(int)ImGuiCol.TextDisabled] = new Vector4(text.X, text.Y, text.Z, 0.55f);
        colors[(int)ImGuiCol.WindowBg]     = winBg;
        colors[(int)ImGuiCol.ChildBg]      = childBg;
        colors[(int)ImGuiCol.PopupBg]      = popupBg;
        colors[(int)ImGuiCol.Border]       = border;
        colors[(int)ImGuiCol.BorderShadow] = new Vector4(0f, 0f, 0f, 0f);
        colors[(int)ImGuiCol.TitleBg] = isDark ?
                                            Darken(winBg, 0.06f) :
                                            Darken(winBg, 0.04f);
        colors[(int)ImGuiCol.TitleBgActive] = isDark ?
                                                  Darken(winBg, 0.02f) :
                                                  Darken(winBg, 0.01f);
        colors[(int)ImGuiCol.TitleBgCollapsed] = isDark ?
                                                     Darken(winBg, 0.06f) :
                                                     Darken(winBg, 0.04f);
        colors[(int)ImGuiCol.MenuBarBg] = winBg;
        colors[(int)ImGuiCol.ScrollbarBg] = isDark ?
                                                Darken(winBg, 0.2f) :
                                                Darken(winBg, 0.03f);
        colors[(int)ImGuiCol.ScrollbarGrab] = isDark ?
                                                  new Vector4(0.32f, 0.36f, 0.46f, 0.8f) :
                                                  new Vector4(0.65f, 0.70f, 0.78f, 0.85f);
        colors[(int)ImGuiCol.ScrollbarGrabHovered] = new Vector4(accent.X, accent.Y, accent.Z, 0.72f);
        colors[(int)ImGuiCol.ScrollbarGrabActive]  = accent;
        colors[(int)ImGuiCol.FrameBg]              = frameBg;
        colors[(int)ImGuiCol.FrameBgHovered]       = new Vector4(accent.X, accent.Y, accent.Z, 0.34f);
        colors[(int)ImGuiCol.FrameBgActive]        = new Vector4(accent.X, accent.Y, accent.Z, 0.50f);
        colors[(int)ImGuiCol.Button]               = new Vector4(accent.X, accent.Y, accent.Z, 0.86f);
        colors[(int)ImGuiCol.ButtonHovered]        = Lighten(accent, 0.12f);
        colors[(int)ImGuiCol.ButtonActive]         = Darken(accent, 0.10f);
        colors[(int)ImGuiCol.Header]               = new Vector4(accent.X, accent.Y, accent.Z, 0.35f);
        colors[(int)ImGuiCol.HeaderHovered]        = new Vector4(accent.X, accent.Y, accent.Z, 0.52f);
        colors[(int)ImGuiCol.HeaderActive]         = new Vector4(accent.X, accent.Y, accent.Z, 0.72f);
        colors[(int)ImGuiCol.Tab]                  = frameBg;
        colors[(int)ImGuiCol.TabHovered]           = new Vector4(accent.X, accent.Y, accent.Z, 0.65f);
        colors[(int)ImGuiCol.TabActive]            = new Vector4(accent.X, accent.Y, accent.Z, 0.85f);
        colors[(int)ImGuiCol.TabUnfocused]         = Darken(frameBg, 0.08f);
        colors[(int)ImGuiCol.TabUnfocusedActive]   = new Vector4(accent.X, accent.Y, accent.Z, 0.55f);
        colors[(int)ImGuiCol.CheckMark] = isDark ?
                                              Lighten(accent, 0.22f) :
                                              Darken(accent, 0.12f);
        colors[(int)ImGuiCol.SliderGrab]           = accent;
        colors[(int)ImGuiCol.SliderGrabActive]     = Lighten(accent, 0.18f);
        colors[(int)ImGuiCol.Separator]            = border;
        colors[(int)ImGuiCol.SeparatorHovered]     = new Vector4(accent.X, accent.Y, accent.Z, 0.65f);
        colors[(int)ImGuiCol.SeparatorActive]      = accent;
        colors[(int)ImGuiCol.ResizeGrip]           = new Vector4(accent.X, accent.Y, accent.Z, 0.24f);
        colors[(int)ImGuiCol.ResizeGripHovered]    = new Vector4(accent.X, accent.Y, accent.Z, 0.45f);
        colors[(int)ImGuiCol.ResizeGripActive]     = new Vector4(accent.X, accent.Y, accent.Z, 0.68f);
        colors[(int)ImGuiCol.DockingPreview]       = new Vector4(accent.X, accent.Y, accent.Z, 0.30f);
        colors[(int)ImGuiCol.DockingEmptyBg]       = winBg;
        colors[(int)ImGuiCol.PlotLines]            = accent;
        colors[(int)ImGuiCol.PlotLinesHovered]     = Lighten(accent, 0.18f);
        colors[(int)ImGuiCol.PlotHistogram]        = accent;
        colors[(int)ImGuiCol.PlotHistogramHovered] = Lighten(accent, 0.18f);
        colors[(int)ImGuiCol.TableHeaderBg] = isDark ?
                                                  new Vector4(acrylic.X + 0.04f, acrylic.Y + 0.05f, acrylic.Z + 0.08f, 0.92f) :
                                                  new Vector4(0.84f,             0.87f,             0.94f,             0.94f);
        colors[(int)ImGuiCol.TableBorderStrong] = border;
        colors[(int)ImGuiCol.TableBorderLight]  = new Vector4(border.X, border.Y, border.Z, border.W * 0.55f);
        colors[(int)ImGuiCol.TableRowBg]        = new Vector4(0f,       0f,       0f,       0f);
        colors[(int)ImGuiCol.TableRowBgAlt] = isDark ?
                                                  new Vector4(1f, 1f, 1f, 0.03f) :
                                                  new Vector4(0f, 0f, 0f, 0.03f);
        colors[(int)ImGuiCol.TextSelectedBg]        = new Vector4(accent.X, accent.Y, accent.Z, 0.28f);
        colors[(int)ImGuiCol.DragDropTarget]        = new Vector4(accent.X, accent.Y, accent.Z, 0.88f);
        colors[(int)ImGuiCol.NavHighlight]          = accent;
        colors[(int)ImGuiCol.NavWindowingHighlight] = new Vector4(accent.X, accent.Y, accent.Z, 0.30f);
        colors[(int)ImGuiCol.NavWindowingDimBg] = new Vector4
        (
            0f,
            0f,
            0f,
            isDark ?
                0.32f :
                0.18f
        );
        colors[(int)ImGuiCol.ModalWindowDimBg] = new Vector4
        (
            0f,
            0f,
            0f,
            isDark ?
                0.52f :
                0.28f
        );

        var ctrlRounding = MathF.Max(4f, MathF.Round(this.RadiusPx * 0.58f));
        style.WindowRounding                       = this.RadiusPx;
        style.ChildRounding                        = ctrlRounding;
        style.PopupRounding                        = ctrlRounding;
        style.FrameRounding                        = ctrlRounding;
        style.TabRounding                          = ctrlRounding;
        WindowSystem.DefaultBackgroundBlurStrength = Math.Clamp(0.5f * this.BlurScale, 0f, 1f);
        WindowSystem.DefaultBackgroundBlurTint =
            new Vector4
            (
                acrylic.X,
                acrylic.Y,
                acrylic.Z,
                isDark ?
                    0.25f :
                    0.45f
            );
        WindowSystem.DefaultBackgroundBlurTintActive =
            new Vector4
            (
                acrylic.X,
                acrylic.Y,
                acrylic.Z,
                isDark ?
                    0.35f :
                    0.55f
            );
        WindowSystem.DefaultBackgroundBlurLuminosity = Vector4.Zero;

        if (invokeStyleChanged)
            Service<InterfaceManager>.GetNullable()?.InvokeStyleChanged();
    }

    public static unsafe WebUIThemeConfig ExtractFromImGuiStyle()
    {
        var style = ImGui.GetStyle();
        if (style.Handle == null)
            return CreatePreset(PresetDefault);

        var colors     = style.Colors;
        var winColor   = colors[(int)ImGuiCol.WindowBg];
        var childColor = colors[(int)ImGuiCol.ChildBg];
        var saVec      = new Vector4(winColor.X, winColor.Y, winColor.Z, Math.Clamp(winColor.W * 0.7f, 0.4f, 0.9f));
        var sgVec = new Vector4
        (
            childColor.X,
            childColor.Y,
            childColor.Z,
            Math.Clamp(childColor.W * 0.65f, 0.25f, 0.8f)
        );

        return new WebUIThemeConfig
        {
            PresetID        = PresetCustom,
            Accent          = ToHex(colors[(int)ImGuiCol.Button]),
            SurfaceAcrylic  = ToCssRgba(saVec),
            SurfaceGaussian = ToCssRgba(sgVec),
            TextColor       = ToHex(colors[(int)ImGuiCol.Text]),
            BorderColor     = ToCssRgba(colors[(int)ImGuiCol.Border]),
            RadiusPx        = Math.Clamp(style.WindowRounding,                              4f, 24f),
            BlurScale       = Math.Clamp(WindowSystem.DefaultBackgroundBlurStrength / 0.5f, 0f, 1.5f),
            SyncToImGui     = true,
        };
    }

    internal static Vector4 ParseColor(string? raw, Vector4 fallback) =>
        TryParseColor(raw, out var color) ?
            color :
            fallback;

    internal static bool TryParseColor(string? raw, out Vector4 color)
    {
        color = default;
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        var s = raw.Trim();
        return s.StartsWith('#') ?
                   TryParseHexColor(s[1..], out color) :
                   TryParseRgbaColor(s, out color);
    }

    private static bool TryParseHexColor(string hex, out Vector4 color)
    {
        color = default;

        foreach (var ch in hex)
        {
            if (!char.IsAsciiHexDigit(ch))
                return false;
        }

        if (hex.Length == 3                                  &&
            TryParseHexByte($"{hex[0]}{hex[0]}", out var r3) &&
            TryParseHexByte($"{hex[1]}{hex[1]}", out var g3) &&
            TryParseHexByte($"{hex[2]}{hex[2]}", out var b3))
        {
            color = new Vector4(r3 / 255f, g3 / 255f, b3 / 255f, 1f);
            return true;
        }

        if (hex.Length is 6 or 8                   &&
            TryParseHexByte(hex[..2],  out var r6) &&
            TryParseHexByte(hex[2..4], out var g6) &&
            TryParseHexByte(hex[4..6], out var b6))
        {
            var a8 = hex.Length == 8 && TryParseHexByte(hex[6..8], out var ab) ?
                         ab / 255f :
                         1f;
            color = new Vector4(r6 / 255f, g6 / 255f, b6 / 255f, a8);
            return true;
        }

        return false;
    }

    private static bool TryParseHexByte(string hexPair, out byte value) =>
        byte.TryParse(hexPair, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);

    private static bool TryParseRgbaColor(string s, out Vector4 color)
    {
        color = default;
        var match = RgbaRegex().Match(s);

        if (!match.Success                                          ||
            !TryParseFiniteFloat(match.Groups[1].Value, out var rr) ||
            !TryParseFiniteFloat(match.Groups[2].Value, out var gg) ||
            !TryParseFiniteFloat(match.Groups[3].Value, out var bb))
        {
            return false;
        }

        var aa = 1f;

        if (match.Groups[4].Success)
        {
            if (!TryParseFiniteFloat(match.Groups[4].Value, out var av))
                return false;
            aa = Math.Clamp(av, 0f, 1f);
        }

        color = new Vector4
        (
            Math.Clamp(rr / 255f, 0f, 1f),
            Math.Clamp(gg / 255f, 0f, 1f),
            Math.Clamp(bb / 255f, 0f, 1f),
            aa
        );
        return true;
    }

    internal static string ToCssRgba(Vector4 c)
    {
        var r = Math.Clamp((int)MathF.Round(c.X * 255f), 0,  255);
        var g = Math.Clamp((int)MathF.Round(c.Y * 255f), 0,  255);
        var b = Math.Clamp((int)MathF.Round(c.Z * 255f), 0,  255);
        var a = Math.Clamp(c.W,                          0f, 1f);
        return string.Create(CultureInfo.InvariantCulture, $"rgba({r}, {g}, {b}, {a:0.###})");
    }

    private static string ToHex(Vector4 c)
    {
        var r = Math.Clamp((int)MathF.Round(c.X * 255f), 0, 255);
        var g = Math.Clamp((int)MathF.Round(c.Y * 255f), 0, 255);
        var b = Math.Clamp((int)MathF.Round(c.Z * 255f), 0, 255);
        return $"#{r:x2}{g:x2}{b:x2}";
    }

    private static Vector4 Lighten(Vector4 c, float amount) =>
        new
        (
            Math.Clamp(c.X + ((1f - c.X) * amount), 0f, 1f),
            Math.Clamp(c.Y + ((1f - c.Y) * amount), 0f, 1f),
            Math.Clamp(c.Z + ((1f - c.Z) * amount), 0f, 1f),
            c.W
        );

    private static Vector4 Darken(Vector4 c, float amount) =>
        new
        (
            Math.Clamp(c.X * (1f - amount), 0f, 1f),
            Math.Clamp(c.Y * (1f - amount), 0f, 1f),
            Math.Clamp(c.Z * (1f - amount), 0f, 1f),
            c.W
        );

    private static bool TryCanonicalizeColor(string? raw, out string canonical)
    {
        canonical = string.Empty;
        if (!TryParseColor(raw, out var vec))
            return false;

        var trimmed = (raw ?? string.Empty).Trim();
        canonical = trimmed.StartsWith('#') ?
                        trimmed.ToLowerInvariant() :
                        ToCssRgba(vec);
        return true;
    }

    private static string NormalizeColorOrFallback(string? raw, string fallback) =>
        TryCanonicalizeColor(raw, out var canonical) ?
            canonical :
            fallback;

    private static bool ContainsUnsafeCssChars(string val) =>
        val.IndexOfAny(['{', '}', ';', '\r', '\n', '<', '>']) >= 0 ||
        ContainsForbiddenCssDirective(val);

    private static bool ContainsForbiddenCssDirective(string val) =>
        val.Contains('<')                                               ||
        val.Contains('>')                                               ||
        val.Contains("url(",        StringComparison.OrdinalIgnoreCase) ||
        val.Contains("expression(", StringComparison.OrdinalIgnoreCase) ||
        val.Contains("@import",     StringComparison.OrdinalIgnoreCase) ||
        val.Contains("javascript:", StringComparison.OrdinalIgnoreCase);

    private static bool TryGetValidJsonColor(JsonElement obj, string name, out string val)
    {
        if (obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String)
            return TryCanonicalizeColor(el.GetString(), out val);

        val = string.Empty;
        return false;
    }

    [GeneratedRegex(@"/\*[\s\S]*?\*/", RegexOptions.Compiled)]
    private static partial Regex CssCommentRegex();

    [GeneratedRegex(@"(--ui-[a-z-]+)\s*:\s*([^;}\n]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex CssVarRegex();

    private const string RgbaPattern =
        @"^rgba?\(\s*([0-9.]+)\s*,\s*([0-9.]+)\s*,\s*([0-9.]+)(?:\s*,\s*([0-9.]+))?\s*\)$";

    [GeneratedRegex(RgbaPattern, RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex RgbaRegex();
}
