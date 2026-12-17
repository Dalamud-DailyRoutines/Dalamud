using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Text.Json;
using System.Threading;
using Dalamud.Interface.ImGuiBackend.Renderers;
using Dalamud.Interface.Windowing;

namespace Dalamud.Interface.WebView.Internal;

internal sealed partial class WebViewInGameWindow
{
    private void ClearDomRegions()
    {
        Volatile.Write(ref this.hasDomBackgroundColor,  0);
        Volatile.Write(ref this.domBackgroundColorRgba, 0u);
        Volatile.Write(ref this.domBackdropRegions,     null);
        Volatile.Write(ref this.interactiveRegions,     null);
        Volatile.Write(ref this.passthroughRegions,     null);
    }

    private void ApplyWindowCommand(JsonElement root)
    {
        if (!root.TryGetProperty("action", out var actionProp) || actionProp.ValueKind != JsonValueKind.String)
        {
            return;
        }

        var action = actionProp.GetString();
        _ = root.TryGetProperty("value", out var valProp);

        switch (action)
        {
            case "setTopMost" when valProp.ValueKind is JsonValueKind.True or JsonValueKind.False:
                this.IsTopMost = valProp.GetBoolean();
                break;
            case "setPinned" when valProp.ValueKind is JsonValueKind.True or JsonValueKind.False:
                this.IsPinned = valProp.GetBoolean();
                break;
            case "setClickthrough" when valProp.ValueKind is JsonValueKind.True or JsonValueKind.False:
                this.IsClickthrough = valProp.GetBoolean();
                break;
            case "setOpacity" when valProp.ValueKind == JsonValueKind.Number:
                this.Opacity = (float)valProp.GetDouble();
                break;
            case "setBackgroundBlur":
                this.BackgroundBlurFactor = valProp.ValueKind == JsonValueKind.Number ?
                                                (float)valProp.GetDouble() :
                                                null;
                break;
            case "setShowTitleBar" when valProp.ValueKind is JsonValueKind.True or JsonValueKind.False:
                this.ShowTitleBar = valProp.GetBoolean();
                break;
            case "setShowBorder" when valProp.ValueKind is JsonValueKind.True or JsonValueKind.False:
                this.ShowBorder = valProp.GetBoolean();
                break;
            case "setResizable" when valProp.ValueKind is JsonValueKind.True or JsonValueKind.False:
                this.AllowResize = valProp.GetBoolean();
                break;
            case "beginDrag":
                this.BeginDrag();
                break;
            case "beginResize":
                this.BeginResize
                (
                    valProp.ValueKind == JsonValueKind.String ?
                        valProp.GetString() ?? "se" :
                        "se"
                );
                break;
            case "openDevTools":
                this.OpenDevTools();
                break;
            case "closeDevTools":
                this.CloseDevTools();
                break;
            case "toggleDevTools":
                if (this.devToolsOpen)
                    this.CloseDevTools();
                else
                    this.OpenDevTools();
                break;
            case "setSize" when valProp.ValueKind == JsonValueKind.Object:
                if (TryReadSizePair(valProp, out var reqW, out var reqH))
                {
                    this.Size = new Vector2
                    (
                        Math.Clamp(reqW, 120f, 4096f),
                        Math.Clamp(reqH, 120f, 4096f)
                    );
                }

                break;
            case "setSizeConstraints":
                switch (valProp.ValueKind)
                {
                    case JsonValueKind.Object:
                        this.ApplySizeConstraintsJson(valProp);
                        break;
                    case JsonValueKind.Null or JsonValueKind.Undefined:
                        this.SizeConstraints = null;
                        break;
                }

                break;
            case "close":
                this.IsOpen = false;
                break;
        }
    }

    private void ApplyDeclaredRegions(JsonElement root)
    {
        if (root.TryGetProperty("bgColor", out var bgProp) && bgProp.ValueKind == JsonValueKind.Number)
        {
            Volatile.Write(ref this.domBackgroundColorRgba, bgProp.GetUInt32());
            Volatile.Write(ref this.hasDomBackgroundColor,  1);
        }

        if (root.TryGetProperty("sizeConstraints", out var scProp) && scProp.ValueKind == JsonValueKind.Object)
        {
            this.ApplySizeConstraintsJson(scProp);
        }

        if (root.TryGetProperty("backdrop", out var bdProp) && bdProp.ValueKind == JsonValueKind.Array)
        {
            Volatile.Write(ref this.domBackdropRegions, ParseBackdropRegions(bdProp));
        }
        else if (root.TryGetProperty("blur", out var blurProp) && blurProp.ValueKind == JsonValueKind.Array)
        {
            Volatile.Write(ref this.domBackdropRegions, ParseBackdropRegions(blurProp));
        }

        if (root.TryGetProperty("interactive", out var intProp) && intProp.ValueKind == JsonValueKind.Array)
        {
            Volatile.Write(ref this.interactiveRegions, ParseHitRects(intProp));
        }

        if (root.TryGetProperty("passthrough", out var passProp) && passProp.ValueKind == JsonValueKind.Array)
        {
            Volatile.Write(ref this.passthroughRegions, ParseHitRects(passProp));
        }
    }

    private void ApplySizeConstraintsJson(JsonElement obj)
    {
        var cur = this.SizeConstraints ??
                  new WindowSizeConstraints
                  {
                      MinimumSize = new Vector2(240f,           160f),
                      MaximumSize = new Vector2(float.MaxValue, float.MaxValue)
                  };
        var minW = ReadOptBound(obj, "minWidth",  cur.MinimumSize.X, isMax: false);
        var minH = ReadOptBound(obj, "minHeight", cur.MinimumSize.Y, isMax: false);
        var maxW = ReadOptBound(obj, "maxWidth",  cur.MaximumSize.X, isMax: true);
        var maxH = ReadOptBound(obj, "maxHeight", cur.MaximumSize.Y, isMax: true);
        if (maxW < minW)
            maxW = float.MaxValue;

        if (maxH < minH)
            maxH = float.MaxValue;

        if (MathF.Abs(minW                      - cur.MinimumSize.X)                      < 0.5f &&
            MathF.Abs(minH                      - cur.MinimumSize.Y)                      < 0.5f &&
            MathF.Abs(MathF.Min(maxW, 100_000f) - MathF.Min(cur.MaximumSize.X, 100_000f)) < 0.5f &&
            MathF.Abs(MathF.Min(maxH, 100_000f) - MathF.Min(cur.MaximumSize.Y, 100_000f)) < 0.5f)
        {
            return;
        }

        this.SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2(minW, minH),
            MaximumSize = new Vector2(maxW, maxH)
        };
        this.NotifyWindowStateChanged();
    }

    private static WebBackdropRegion[]? ParseBackdropRegions(JsonElement arrayProp)
    {
        var count = arrayProp.GetArrayLength();
        if (count == 0)
            return null;

        var list = new List<WebBackdropRegion>(count);

        foreach (var item in arrayProp.EnumerateArray())
        {
            var mat = item.TryGetProperty("material", out var matProp) && matProp.ValueKind == JsonValueKind.String ?
                          matProp.GetString()?.Trim().ToLowerInvariant() ?? "acrylic" :
                          "acrylic";

            WebBackdropMaterialKind kind;
            var                     customId = 0;

            switch (mat)
            {
                case "acrylic":
                    kind = WebBackdropMaterialKind.Acrylic;
                    break;
                case "glass":
                    kind = WebBackdropMaterialKind.Glass;
                    break;
                case "gaussian":
                    kind = WebBackdropMaterialKind.Gaussian;
                    break;
                default:
                    if (!BackdropShaderRegistry.TryGetId(mat, out customId))
                        continue;

                    kind = WebBackdropMaterialKind.Custom;
                    break;
            }

            var x = ReadFloat(item, "x");
            var y = ReadFloat(item, "y");
            var w = ReadFloat(item, "w");
            var h = ReadFloat(item, "h");
            if (w <= 1f || h <= 1f)
                continue;

            var strength = ReadFloat
            (
                item,
                "strength",
                kind == WebBackdropMaterialKind.Gaussian ?
                    6f :
                    4f
            );
            if (kind == WebBackdropMaterialKind.Acrylic && strength <= 0.01f)
                continue;

            list.Add
            (
                new WebBackdropRegion
                (
                    X: x,
                    Y: y,
                    Width: w,
                    Height: h,
                    Rounding: ReadFloat(item, "rounding"),
                    Corners: (int)ReadFloat(item, "corners", 15) & 15,
                    Strength: strength,
                    Noise: ReadFloat(item, "noise", 0.17f),
                    Kind: kind,
                    CustomEffectId: customId,
                    Refraction: ReadFloat(item,   "refraction",   16f),
                    Chroma: ReadFloat(item,       "chroma",       2.5f),
                    EdgeWidth: ReadFloat(item,    "edge",         28f),
                    LiquidWarp: ReadFloat(item,   "warp",         1.2f),
                    MaterialId: ReadFloat(item,   "materialId",   1f),
                    TintStrength: ReadFloat(item, "tintStrength", 0.08f),
                    GlowStrength: ReadFloat(item, "glowStrength", 0.38f),
                    GlowRadius: ReadFloat(item,   "glowRadius",   90f),
                    TintColor: ParseColor(item, "tint", new Vector4(1f,    1f,    1f, 0.25f)),
                    GlowColor: ParseColor(item, "glow", new Vector4(0.75f, 0.88f, 1f, 1f))
                )
            );
        }

        return list.Count == 0 ?
                   null :
                   [.. list];
    }

    private static bool TryReadSizePair(JsonElement obj, out float w, out float h)
    {
        w = ReadFloat(obj, "width");
        h = ReadFloat(obj, "height");
        return w > 0f && h > 0f;
    }

    private static float ReadOptBound(JsonElement obj, string propName, float fallback, bool isMax)
    {
        if (!obj.TryGetProperty(propName, out var prop) || prop.ValueKind != JsonValueKind.Number)
        {
            return fallback;
        }

        var v = (float)prop.GetDouble();
        if (!float.IsFinite(v))
            return fallback;

        if (isMax)
            return v > 0f ?
                       Math.Max(120f, v) :
                       float.MaxValue;

        return Math.Clamp(v, 120f, 4096f);
    }

    private static Vector4 ParseColor(JsonElement obj, string propName, Vector4 fallback)
    {
        if (!obj.TryGetProperty(propName, out var prop) || prop.ValueKind != JsonValueKind.String)
        {
            return fallback;
        }

        var s = prop.GetString()?.Trim();
        if (string.IsNullOrEmpty(s) || !s.StartsWith('#'))
            return fallback;

        var hex = s[1..];

        if (hex.Length is 6 or 8                                                                      &&
            byte.TryParse(hex[..2],  NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var r) &&
            byte.TryParse(hex[2..4], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var g) &&
            byte.TryParse(hex[4..6], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var b))
        {
            var a = hex.Length == 8 && byte.TryParse(hex[6..8], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var ab) ?
                        ab / 255f :
                        1f;
            return new Vector4(r / 255f, g / 255f, b / 255f, a);
        }

        return fallback;
    }

    private static WebHitRect[]? ParseHitRects(JsonElement arrayProp)
    {
        var count = arrayProp.GetArrayLength();
        if (count == 0)
            return null;

        var rects = new WebHitRect[count];
        var idx   = 0;

        foreach (var item in arrayProp.EnumerateArray())
        {
            rects[idx++] = new WebHitRect
            (
                ReadFloat(item, "x"),
                ReadFloat(item, "y"),
                ReadFloat(item, "w"),
                ReadFloat(item, "h")
            );
        }

        return rects;
    }

    private static float ReadFloat(JsonElement obj, string propName, float fallback = 0f) =>
        obj.TryGetProperty(propName, out var prop) && prop.ValueKind == JsonValueKind.Number ?
            (float)prop.GetDouble() :
            fallback;

    private enum WebBackdropMaterialKind
    {
        Acrylic,
        Glass,
        Gaussian,
        Custom
    }

    private readonly record struct WebBackdropRegion
    (
        float                   X,
        float                   Y,
        float                   Width,
        float                   Height,
        float                   Rounding,
        int                     Corners,
        float                   Strength,
        float                   Noise,
        WebBackdropMaterialKind Kind,
        int                     CustomEffectId,
        float                   Refraction,
        float                   Chroma,
        float                   EdgeWidth,
        float                   LiquidWarp,
        float                   MaterialId,
        float                   TintStrength,
        float                   GlowStrength,
        float                   GlowRadius,
        Vector4                 TintColor,
        Vector4                 GlowColor
    );

    private readonly record struct WebHitRect
    (
        float X,
        float Y,
        float Width,
        float Height
    )
    {
        public bool Contains(Vector2 pos) =>
            this.Width > 0f && this.Height > 0f && pos.X >= this.X && pos.Y >= this.Y && pos.X <= this.X + this.Width && pos.Y <= this.Y + this.Height;
    }
}
