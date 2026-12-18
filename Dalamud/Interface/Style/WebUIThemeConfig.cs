using System;
using System.Globalization;
using System.Numerics;
using System.Text.RegularExpressions;

namespace Dalamud.Interface.Style;

/// <summary>
/// Default CSS-token theme configuration projected onto plugin WebViews.
/// </summary>
internal sealed partial class WebUIThemeConfig
{
    public const string PresetDefault = "default";

    public string PresetId { get; set; } = PresetDefault;

    public string Accent { get; set; } = "#3b78e7";

    public string SurfaceAcrylic { get; set; } = "rgba(18, 20, 28, 0.76)";

    public string SurfaceGaussian { get; set; } = "rgba(20, 24, 34, 0.68)";

    public string TextColor { get; set; } = "#f4f6fb";

    public string BorderColor { get; set; } = "rgba(255, 255, 255, 0.18)";

    public float RadiusPx { get; set; } = 14f;

    public float BlurScale { get; set; } = 1f;

    public static WebUIThemeConfig CreateDefault()
    {
        var theme = new WebUIThemeConfig();
        theme.Normalize();
        return theme;
    }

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
        if (string.IsNullOrWhiteSpace(this.PresetId))
            this.PresetId = PresetDefault;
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

    private static Vector4 ParseColor(string? raw, Vector4 fallback) =>
        TryParseColor(raw, out var color) ?
            color :
            fallback;

    private static bool TryParseColor(string? raw, out Vector4 color)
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

    private static string ToCssRgba(Vector4 c)
    {
        var r = Math.Clamp((int)MathF.Round(c.X * 255f), 0,  255);
        var g = Math.Clamp((int)MathF.Round(c.Y * 255f), 0,  255);
        var b = Math.Clamp((int)MathF.Round(c.Z * 255f), 0,  255);
        var a = Math.Clamp(c.W,                          0f, 1f);
        return string.Create(CultureInfo.InvariantCulture, $"rgba({r}, {g}, {b}, {a:0.###})");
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

    private const string RgbaPattern =
        @"^rgba?\(\s*([0-9.]+)\s*,\s*([0-9.]+)\s*,\s*([0-9.]+)(?:\s*,\s*([0-9.]+))?\s*\)$";

    [GeneratedRegex(RgbaPattern, RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex RgbaRegex();
}
