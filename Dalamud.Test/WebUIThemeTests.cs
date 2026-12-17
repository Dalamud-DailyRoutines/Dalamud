using System.Numerics;
using Dalamud.Interface.Style;
using Xunit;

namespace Dalamud.Test;

public sealed class WebUIThemeTests
{
    [Fact]
    public void DefaultPresetMatchesModernLiquidGlassTokens()
    {
        var theme = WebUIThemeConfig.CreatePreset(WebUIThemeConfig.PresetDefault);
        Assert.Equal("default", theme.PresetID);
        Assert.Equal("#3b78e7", theme.Accent);
        Assert.True(theme.SyncToImGui);

        var css = theme.ToCssBlock();
        Assert.Contains("--ui-accent: #3b78e7;", css);
        Assert.Contains("--ui-radius-shell: 14px;", css);
    }

    [Fact]
    public void TryApplyCssOrJsonParsesCssVarsAndJson()
    {
        var theme = WebUIThemeConfig.CreatePreset(WebUIThemeConfig.PresetDefault);
        var okCss = theme.TryApplyCssOrJson(":root { --ui-accent: #d85c79; --ui-radius-shell: 18px; }");
        Assert.True(okCss);
        Assert.Equal(WebUIThemeConfig.PresetCustom, theme.PresetID);
        Assert.Equal("#d85c79", theme.Accent);
        Assert.Equal(18f, theme.RadiusPx);

        var okJson = theme.TryApplyCssOrJson("{\"accent\":\"#10b981\",\"radiusPx\":99}");
        Assert.True(okJson);
        Assert.Equal("#10b981", theme.Accent);
        Assert.Equal(24f, theme.RadiusPx);
    }

    [Fact]
    public void ParseColorParsesHexAndRgbaAccurately()
    {
        var hex = WebUIThemeConfig.ParseColor("#ff8040", Vector4.Zero);
        Assert.InRange(hex.X, 0.99f, 1.0f);
        Assert.InRange(hex.Y, 0.49f, 0.51f);
        Assert.Equal(1f, hex.W);

        var rgba = WebUIThemeConfig.ParseColor("rgba(18, 20, 28, 0.56)", Vector4.Zero);
        Assert.InRange(rgba.W, 0.55f, 0.57f);
    }

    [Fact]
    public void PresetLightProducesLightSchemeAndExpectedTokens()
    {
        var light = WebUIThemeConfig.CreatePreset(WebUIThemeConfig.PresetLight);
        Assert.Equal(WebUIThemeConfig.PresetLight, light.PresetID);
        Assert.Equal("#2563eb", light.Accent);
        Assert.Equal(0.9f, light.BlurScale);

        var json = System.Text.Json.JsonSerializer.Serialize(light.BuildRuntimePayload(1f, 13f));
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        Assert.Equal("light", doc.RootElement.GetProperty("colorScheme").GetString());
    }

    [Fact]
    public void TryApplyCssOrJsonRejectsCssInjectionAndRoundTripsBlurScale()
    {
        var theme = WebUIThemeConfig.CreatePreset(WebUIThemeConfig.PresetDefault);

        Assert.False(theme.TryApplyCssOrJson(":root { --ui-accent: #123456; background: url(https://evil.invalid); }"));
        Assert.False(theme.TryApplyCssOrJson(":root { --ui-accent: # 1 2 3; }"));
        Assert.Equal("#3b78e7", theme.Accent);

        var ok = theme.TryApplyCssOrJson("/* comment */ :root { --ui-accent: #AABBCC; --ui-blur-scale: 0.45; }");
        Assert.True(ok);
        Assert.Equal("#aabbcc", theme.Accent);
        Assert.Equal(0.45f, theme.BlurScale, 2);

        var css = theme.ToCssBlock();
        Assert.Contains("--ui-blur-scale: 0.45;", css);
    }

    [Fact]
    public void NormalizeUpgradesLegacyLowOpacityDefaultPresets()
    {
        var legacyDark = new WebUIThemeConfig
        {
            PresetID = WebUIThemeConfig.PresetDefault,
            SurfaceAcrylic = "rgba(18, 20, 28, 0.56)",
            SurfaceGaussian = "rgba(24, 28, 40, 0.34)",
        };
        legacyDark.Normalize();
        Assert.Equal("rgba(18, 20, 28, 0.76)", legacyDark.SurfaceAcrylic);
        Assert.Equal("rgba(20, 24, 34, 0.68)", legacyDark.SurfaceGaussian);

        var custom = new WebUIThemeConfig
        {
            PresetID = WebUIThemeConfig.PresetCustom,
            SurfaceAcrylic = "rgba(18, 20, 28, 0.56)",
            SurfaceGaussian = "rgba(24, 28, 40, 0.34)",
        };
        custom.Normalize();
        Assert.Equal("rgba(18, 20, 28, 0.56)", custom.SurfaceAcrylic);
        Assert.Equal("rgba(24, 28, 40, 0.34)", custom.SurfaceGaussian);
    }
}
