using System;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Bindings.ImGui;
using Dalamud.Data;
using Dalamud.Game;
using Dalamud.Game.Gui;
using Dalamud.Game.Text.SeStringHandling;
using Dalamud.Interface.Colors;
using Dalamud.Interface.ImGuiBackend.Renderers;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Interface.Windowing;
using Dalamud.IoC;

using LuminaAction = global::Lumina.Excel.Sheets.Action;
using LuminaActionTransient = global::Lumina.Excel.Sheets.ActionTransient;
using LuminaItem = global::Lumina.Excel.Sheets.Item;

namespace Dalamud.Interface.WebView.Internal;

internal sealed partial class WebViewInGameWindow
{
    private void ClearDomRegions()
    {
        Volatile.Write(ref this.hasDomBackgroundColor, 0);
        Volatile.Write(ref this.domBackgroundColorRgba, 0u);
        Volatile.Write(ref this.domBackdropRegions, null);
        Volatile.Write(ref this.interactiveRegions, null);
        Volatile.Write(ref this.passthroughRegions, null);
    }

    private void HandleSurfaceMessage(string rawJson)
    {
        if (this.disposed)
            return;

        if (!string.IsNullOrEmpty(rawJson) && rawJson.Contains("\"__dalamud\"", StringComparison.Ordinal))
        {
            try
            {
                using var doc = JsonDocument.Parse(rawJson);
                var root = doc.RootElement;
                if (root.ValueKind == JsonValueKind.Object
                    && root.TryGetProperty("__dalamud", out var kindProp)
                    && kindProp.ValueKind == JsonValueKind.String)
                {
                    this.HandleRuntimeMessage(kindProp.GetString(), root);
                    return;
                }
            }
            catch (JsonException)
            {
                // Non-runtime payloads fall through to plugin subscribers.
            }
        }

        Action<string>? handlers;
        lock (this.messageEventLock)
            handlers = this.externalMessageReceived;

        if (handlers is null)
            return;

        foreach (var entry in handlers.GetInvocationList())
        {
            if (this.disposed)
                return;

            try
            {
                ((Action<string>)entry).Invoke(rawJson);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "[WebViewInGameWindow] External MessageReceived handler threw");
            }
        }
    }

    private void HandleRuntimeMessage(string? kind, JsonElement root)
    {
        switch (kind)
        {
            case "ready":
            {
                var streamsSnapshot = new Dictionary<string, object>(StringComparer.Ordinal);
                foreach (var pair in this.streamChannels)
                {
                    streamsSnapshot[pair.Key] = new
                    {
                        url = pair.Value.Url,
                        seq = pair.Value.Seq,
                        length = pair.Value.Length,
                    };
                }

                this.surface.PostMessage(JsonSerializer.Serialize(new
                {
                    __dalamud = "hydrate",
                    window = this.BuildWindowStatePayload(),
                    states = new Dictionary<string, JsonElement>(this.stateChannels, StringComparer.Ordinal),
                    streams = streamsSnapshot,
                    theme = Volatile.Read(ref this.latestThemePayload),
                }));
                break;
            }

            case "windowCmd":
                this.ApplyWindowCommand(root);
                break;

            case "regions":
                this.ApplyDeclaredRegions(root);
                break;

            case "event":
                this.HandleEventMessage(root);
                break;

            case "gameHover":
                this.HandleGameHoverMessage(root);
                break;

            case "gameAction":
                this.HandleGameActionMessage(root);
                break;

            case "invoke":
                if (root.TryGetProperty("reqId", out var reqProp)
                    && root.TryGetProperty("cmd", out var cmdProp)
                    && cmdProp.ValueKind == JsonValueKind.String)
                {
                    var reqId = reqProp.GetInt64();
                    var cmd = cmdProp.GetString()!;
                    var payload = root.TryGetProperty("payload", out var payProp)
                        ? payProp.Clone()
                        : default;
                    _ = Task.Run(() => this.DispatchInvokeAsync(reqId, cmd, payload));
                }

                break;
        }
    }

    private void ApplyWindowCommand(JsonElement root)
    {
        if (!root.TryGetProperty("action", out var actionProp) || actionProp.ValueKind != JsonValueKind.String)
            return;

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
                this.BackgroundBlurFactor = valProp.ValueKind == JsonValueKind.Number
                    ? (float)valProp.GetDouble()
                    : null;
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
                this.BeginResize(valProp.ValueKind == JsonValueKind.String ? valProp.GetString() ?? "se" : "se");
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
                    this.Size = new Vector2(
                        Math.Clamp(reqW, 120f, 4096f),
                        Math.Clamp(reqH, 120f, 4096f));
                }

                break;
            case "setSizeConstraints":
                if (valProp.ValueKind == JsonValueKind.Object)
                    this.ApplySizeConstraintsJson(valProp);
                else if (valProp.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
                    this.SizeConstraints = null;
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
            Volatile.Write(ref this.hasDomBackgroundColor, 1);
        }

        if (root.TryGetProperty("sizeConstraints", out var scProp) && scProp.ValueKind == JsonValueKind.Object)
            this.ApplySizeConstraintsJson(scProp);

        if (root.TryGetProperty("backdrop", out var bdProp) && bdProp.ValueKind == JsonValueKind.Array)
            Volatile.Write(ref this.domBackdropRegions, ParseBackdropRegions(bdProp));
        else if (root.TryGetProperty("blur", out var blurProp) && blurProp.ValueKind == JsonValueKind.Array)
            Volatile.Write(ref this.domBackdropRegions, ParseBackdropRegions(blurProp));

        if (root.TryGetProperty("interactive", out var intProp) && intProp.ValueKind == JsonValueKind.Array)
            Volatile.Write(ref this.interactiveRegions, ParseHitRects(intProp));

        if (root.TryGetProperty("passthrough", out var passProp) && passProp.ValueKind == JsonValueKind.Array)
            Volatile.Write(ref this.passthroughRegions, ParseHitRects(passProp));
    }

    private async Task DispatchInvokeAsync(long reqId, string cmd, JsonElement payload)
    {
        if (this.disposed)
            return;

        if (!this.commandHandlers.TryGetValue(cmd, out var handler))
        {
            this.surface.PostMessage(JsonSerializer.Serialize(new
            {
                __dalamud = "invokeResult",
                reqId,
                ok = false,
                error = new { code = "COMMAND_NOT_FOUND", message = $"Unknown command: {cmd}" },
            }));
            return;
        }

        try
        {
            var result = await handler(payload).ConfigureAwait(false);
            if (this.disposed)
                return;

            this.surface.PostMessage(JsonSerializer.Serialize(new
            {
                __dalamud = "invokeResult",
                reqId,
                ok = true,
                result,
            }));
        }
        catch (WebCommandException ex)
        {
            Log.Debug(ex, "[WebViewInGameWindow] RPC command {Command} rejected code={Code}", cmd, ex.Code);
            if (!this.disposed)
            {
                this.surface.PostMessage(JsonSerializer.Serialize(new
                {
                    __dalamud = "invokeResult",
                    reqId,
                    ok = false,
                    error = new { code = ex.Code, message = ex.Message, details = ex.Details },
                }));
            }
        }
        catch (OperationCanceledException)
        {
            if (!this.disposed)
            {
                this.surface.PostMessage(JsonSerializer.Serialize(new
                {
                    __dalamud = "invokeResult",
                    reqId,
                    ok = false,
                    error = new { code = "CANCELLED", message = "Command was cancelled." },
                }));
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "[WebViewInGameWindow] RPC command {Command} failed", cmd);
            if (!this.disposed)
            {
                this.surface.PostMessage(JsonSerializer.Serialize(new
                {
                    __dalamud = "invokeResult",
                    reqId,
                    ok = false,
                    error = new { code = "INTERNAL_ERROR", message = ex.Message },
                }));
            }
        }
    }

    private static WebBackdropRegion[]? ParseBackdropRegions(JsonElement arrayProp)
    {
        var count = arrayProp.GetArrayLength();
        if (count == 0)
            return null;

        var list = new List<WebBackdropRegion>(count);
        foreach (var item in arrayProp.EnumerateArray())
        {
            var mat = item.TryGetProperty("material", out var matProp) && matProp.ValueKind == JsonValueKind.String
                ? matProp.GetString()?.Trim().ToLowerInvariant() ?? "acrylic"
                : "acrylic";

            var kind = WebBackdropMaterialKind.Acrylic;
            var customId = 0;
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

            var strength = ReadFloat(item, "strength", kind == WebBackdropMaterialKind.Gaussian ? 6f : 4f);
            if (kind == WebBackdropMaterialKind.Acrylic && strength <= 0.01f)
                continue;

            list.Add(new WebBackdropRegion(
                X: x,
                Y: y,
                Width: w,
                Height: h,
                Rounding: ReadFloat(item, "rounding"),
                Strength: strength,
                Noise: ReadFloat(item, "noise", 0.17f),
                Kind: kind,
                CustomEffectId: customId,
                Refraction: ReadFloat(item, "refraction", 16f),
                Chroma: ReadFloat(item, "chroma", 2.5f),
                EdgeWidth: ReadFloat(item, "edge", 28f),
                LiquidWarp: ReadFloat(item, "warp", 1.2f),
                MaterialId: ReadFloat(item, "materialId", 1f),
                TintStrength: ReadFloat(item, "tintStrength", 0.08f),
                GlowStrength: ReadFloat(item, "glowStrength", 0.38f),
                GlowRadius: ReadFloat(item, "glowRadius", 90f),
                TintColor: ParseColor(item, "tint", new Vector4(1f, 1f, 1f, 0.25f)),
                GlowColor: ParseColor(item, "glow", new Vector4(0.75f, 0.88f, 1f, 1f))));
        }

        return list.Count == 0 ? null : [.. list];
    }

    private static bool TryReadSizePair(JsonElement obj, out float w, out float h)
    {
        w = ReadFloat(obj, "width");
        h = ReadFloat(obj, "height");
        return w > 0f && h > 0f;
    }

    private void ApplySizeConstraintsJson(JsonElement obj)
    {
        var cur = this.SizeConstraints ?? new WindowSizeConstraints
        {
            MinimumSize = new Vector2(240f, 160f),
            MaximumSize = new Vector2(float.MaxValue, float.MaxValue),
        };
        var minW = ReadOptBound(obj, "minWidth", cur.MinimumSize.X, isMax: false);
        var minH = ReadOptBound(obj, "minHeight", cur.MinimumSize.Y, isMax: false);
        var maxW = ReadOptBound(obj, "maxWidth", cur.MaximumSize.X, isMax: true);
        var maxH = ReadOptBound(obj, "maxHeight", cur.MaximumSize.Y, isMax: true);
        if (maxW < minW)
            maxW = float.MaxValue;
        if (maxH < minH)
            maxH = float.MaxValue;

        if (MathF.Abs(minW - cur.MinimumSize.X) < 0.5f
            && MathF.Abs(minH - cur.MinimumSize.Y) < 0.5f
            && MathF.Abs(MathF.Min(maxW, 100_000f) - MathF.Min(cur.MaximumSize.X, 100_000f)) < 0.5f
            && MathF.Abs(MathF.Min(maxH, 100_000f) - MathF.Min(cur.MaximumSize.Y, 100_000f)) < 0.5f)
        {
            return;
        }

        this.SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2(minW, minH),
            MaximumSize = new Vector2(maxW, maxH),
        };
        this.NotifyWindowStateChanged();
    }

    private static float ReadOptBound(JsonElement obj, string propName, float fallback, bool isMax)
    {
        if (!obj.TryGetProperty(propName, out var prop) || prop.ValueKind != JsonValueKind.Number)
            return fallback;

        var v = (float)prop.GetDouble();
        if (!float.IsFinite(v))
            return fallback;

        if (isMax)
            return v > 0f ? Math.Max(120f, v) : float.MaxValue;

        return Math.Clamp(v, 120f, 4096f);
    }

    private static Vector4 ParseColor(JsonElement obj, string propName, Vector4 fallback)
    {
        if (!obj.TryGetProperty(propName, out var prop) || prop.ValueKind != JsonValueKind.String)
            return fallback;

        var s = prop.GetString()?.Trim();
        if (string.IsNullOrEmpty(s))
            return fallback;

        if (s.StartsWith('#'))
        {
            var hex = s[1..];
            if (hex.Length is 6 or 8
                && byte.TryParse(hex[..2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var r)
                && byte.TryParse(hex[2..4], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var g)
                && byte.TryParse(hex[4..6], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var b))
            {
                var a = hex.Length == 8
                    && byte.TryParse(hex[6..8], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var ab)
                    ? ab / 255f
                    : 1f;
                return new Vector4(r / 255f, g / 255f, b / 255f, a);
            }
        }

        return fallback;
    }

    private static WebHitRect[]? ParseHitRects(JsonElement arrayProp)
    {
        var count = arrayProp.GetArrayLength();
        if (count == 0)
            return null;

        var rects = new WebHitRect[count];
        var idx = 0;
        foreach (var item in arrayProp.EnumerateArray())
        {
            rects[idx++] = new WebHitRect(
                ReadFloat(item, "x"),
                ReadFloat(item, "y"),
                ReadFloat(item, "w"),
                ReadFloat(item, "h"));
        }

        return rects;
    }

    private static float ReadFloat(JsonElement obj, string propName, float fallback = 0f) =>
        obj.TryGetProperty(propName, out var prop) && prop.ValueKind == JsonValueKind.Number
            ? (float)prop.GetDouble()
            : fallback;

    private enum WebBackdropMaterialKind
    {
        Acrylic,
        Glass,
        Gaussian,
        Custom,
    }

    private readonly record struct WebBackdropRegion(
        float X,
        float Y,
        float Width,
        float Height,
        float Rounding,
        float Strength,
        float Noise,
        WebBackdropMaterialKind Kind,
        int CustomEffectId,
        float Refraction,
        float Chroma,
        float EdgeWidth,
        float LiquidWarp,
        float MaterialId,
        float TintStrength,
        float GlowStrength,
        float GlowRadius,
        Vector4 TintColor,
        Vector4 GlowColor);

    private sealed record StreamDescriptor(string Url, long Seq, int Length);

    private sealed record HoverTooltipState(string Title, string Subtitle, string Description);

    private void RemoveEventListener(string eventName, Action<JsonElement> handler)
    {
        lock (this.eventLock)
        {
            if (this.eventListeners.TryGetValue(eventName, out var list))
            {
                list.Remove(handler);
                if (list.Count == 0)
                    this.eventListeners.Remove(eventName);
            }
        }
    }

    private void HandleEventMessage(JsonElement root)
    {
        if (!root.TryGetProperty("name", out var nameProp) || nameProp.ValueKind != JsonValueKind.String)
            return;

        var eventName = nameProp.GetString();
        if (string.IsNullOrWhiteSpace(eventName))
            return;

        Action<JsonElement>[]? snapshot = null;
        lock (this.eventLock)
        {
            if (this.eventListeners.TryGetValue(eventName, out var list) && list.Count > 0)
                snapshot = [.. list];
        }

        if (snapshot is null)
            return;

        var payload = root.TryGetProperty("payload", out var payloadProp)
            ? payloadProp.Clone()
            : default;

        foreach (var listener in snapshot)
        {
            try
            {
                listener(payload);
            }
            catch (Exception ex)
            {
                Log.Warning(ex, "[WebViewInGameWindow] Event listener failed for {EventName}", eventName);
            }
        }
    }

    private sealed class EventSubscription(
        WebViewInGameWindow owner,
        string eventName,
        Action<JsonElement> handler) : IDisposable
    {
        private int disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref this.disposed, 1) == 0)
                owner.RemoveEventListener(eventName, handler);
        }
    }

    private static string HashChannel(string channel)
    {
        var hash = 2166136261u;
        foreach (var ch in channel)
        {
            hash ^= ch;
            hash *= 16777619u;
        }

        return hash.ToString("x8", CultureInfo.InvariantCulture);
    }

    private void HandleGameHoverMessage(JsonElement root)
    {
        var kind = root.TryGetProperty("kind", out var kp) && kp.ValueKind == JsonValueKind.String
            ? kp.GetString()
            : null;
        if (string.Equals(kind, "clear", StringComparison.OrdinalIgnoreCase))
        {
            if (Service<GameGui>.GetNullable() is { } gui)
                gui.HoveredItem = 0;
            lock (this.hoverLock)
                this.activeTooltip = null;
            return;
        }

        if (!root.TryGetProperty("id", out var idProp) || idProp.ValueKind != JsonValueKind.Number)
            return;

        var id = idProp.GetUInt32();
        var isHq = root.TryGetProperty("hq", out var hqProp)
            && (hqProp.ValueKind == JsonValueKind.True
                || (hqProp.ValueKind == JsonValueKind.Number && hqProp.GetInt32() != 0));
        var dm = Service<DataManager>.GetNullable();
        if (dm is null || id == 0)
            return;

        if (string.Equals(kind, "item", StringComparison.OrdinalIgnoreCase))
        {
            if (Service<GameGui>.GetNullable() is { } gui)
                gui.HoveredItem = isHq ? id + 1_000_000UL : id;

            if (dm.GetExcelSheet<LuminaItem>()?.TryGetRow(id, out var item) == true)
            {
                var title = item.Name.ExtractText().Trim();
                if (isHq)
                    title += " (HQ)";
                var sub = $"Item #{id} | iLv.{item.LevelItem.RowId}";
                var desc = item.Description.ExtractText().Trim();
                lock (this.hoverLock)
                    this.activeTooltip = string.IsNullOrEmpty(title) ? null : new HoverTooltipState(title, sub, desc);
            }
        }
        else if (string.Equals(kind, "action", StringComparison.OrdinalIgnoreCase))
        {
            if (dm.GetExcelSheet<LuminaAction>()?.TryGetRow(id, out var act) == true)
            {
                var title = act.Name.ExtractText().Trim();
                var castSec = act.Cast100ms / 10f;
                var recastSec = act.Recast100ms / 10f;
                var sub = string.Create(
                    CultureInfo.InvariantCulture,
                    $"Action #{id} | Cast {castSec:0.0}s | Recast {recastSec:0.0}s");
                var desc = dm.GetExcelSheet<LuminaActionTransient>()?.TryGetRow(id, out var trans) == true
                    ? trans.Description.ExtractText().Trim()
                    : string.Empty;
                lock (this.hoverLock)
                    this.activeTooltip = string.IsNullOrEmpty(title) ? null : new HoverTooltipState(title, sub, desc);
            }
        }
    }

    private void HandleGameActionMessage(JsonElement root)
    {
        var action = root.TryGetProperty("action", out var ap) && ap.ValueKind == JsonValueKind.String
            ? ap.GetString()
            : null;
        if (string.Equals(action, "linkItem", StringComparison.OrdinalIgnoreCase))
        {
            if (root.TryGetProperty("id", out var idProp) && idProp.ValueKind == JsonValueKind.Number)
            {
                var id = idProp.GetUInt32();
                var isHq = root.TryGetProperty("hq", out var hqp) && hqp.ValueKind == JsonValueKind.True;
                if (id > 0)
                {
                    _ = Service<Framework>.GetNullable()?.RunOnFrameworkThread(() =>
                    {
                        if (!this.disposed)
                            Service<ChatGui>.GetNullable()?.Print(SeString.CreateItemLink(id, isHq));
                    });
                }
            }
        }
        else if (string.Equals(action, "openMap", StringComparison.OrdinalIgnoreCase))
        {
            var territoryId = root.TryGetProperty("territoryId", out var tp) && tp.ValueKind == JsonValueKind.Number
                ? tp.GetUInt32()
                : 0u;
            var mapId = root.TryGetProperty("mapId", out var mp) && mp.ValueKind == JsonValueKind.Number
                ? mp.GetUInt32()
                : 0u;
            var x = ReadFloat(root, "x");
            var z = ReadFloat(root, "z");
            if (territoryId > 0 && mapId > 0)
            {
                _ = Service<Framework>.GetNullable()?.RunOnFrameworkThread(() =>
                {
                    if (!this.disposed)
                    {
                        _ = Service<GameGui>.GetNullable()?.OpenMapWithMapLink(
                            territoryId,
                            mapId,
                            new Vector3(x, 0f, z));
                    }
                });
            }
        }
    }

    private void DrawActiveGameTooltip(bool windowHovered)
    {
        HoverTooltipState? tip;
        lock (this.hoverLock)
            tip = this.activeTooltip;

        var isActive = windowHovered && tip is not null;
        var dt = Math.Clamp(ImGui.GetIO().DeltaTime, 0.001f, 0.05f);
        if (isActive)
        {
            this.renderedTooltip = tip;
            this.tooltipAnchorPos = ImGui.GetMousePos();
            this.tooltipAnim = MathF.Min(1f, this.tooltipAnim + (dt / 0.13f));
        }
        else
        {
            this.tooltipAnim = MathF.Max(0f, this.tooltipAnim - (dt / 0.10f));
            if (this.tooltipAnim <= 0.005f)
            {
                this.renderedTooltip = null;
                return;
            }
        }

        if (this.renderedTooltip is not { } shown)
            return;

        var eased = isActive
            ? 1f - MathF.Pow(1f - this.tooltipAnim, 3f)
            : this.tooltipAnim * this.tooltipAnim;
        var scale = ImGuiHelpers.GlobalScale;
        var slideY = (1f - eased) * 5f * scale;
        var vp = ImGui.GetWindowViewport();
        var margin = 8f * scale;
        var rawPos = this.tooltipAnchorPos + new Vector2(14f * scale, (16f * scale) + slideY);
        var maxPos = vp.WorkPos + vp.WorkSize - this.tooltipLastSize - new Vector2(margin, margin);
        var clampedPos = new Vector2(
            Math.Clamp(rawPos.X, vp.WorkPos.X + margin, Math.Max(vp.WorkPos.X + margin, maxPos.X)),
            Math.Clamp(rawPos.Y, vp.WorkPos.Y + margin, Math.Max(vp.WorkPos.Y + margin, maxPos.Y)));

        // Override the frameless WebView zero-padding style so game tooltips keep card spacing.
        using var style = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, new Vector2(12f, 9f) * scale)
            .Push(ImGuiStyleVar.WindowRounding, 8f * scale)
            .Push(ImGuiStyleVar.WindowBorderSize, 1f)
            .Push(ImGuiStyleVar.ItemSpacing, new Vector2(6f, 4f) * scale)
            .Push(ImGuiStyleVar.Alpha, eased);
        using var colors = ImRaii.PushColor(ImGuiCol.PopupBg, new Vector4(0.075f, 0.090f, 0.130f, 0.94f))
            .Push(ImGuiCol.Border, new Vector4(1f, 1f, 1f, 0.16f));

        ImGui.SetNextWindowPos(clampedPos, ImGuiCond.Always);
        ImGui.BeginTooltip();
        ImGui.TextUnformatted(shown.Title);
        if (!string.IsNullOrEmpty(shown.Subtitle))
            ImGui.TextColored(ImGuiColors.DalamudGrey, shown.Subtitle);
        if (!string.IsNullOrEmpty(shown.Description))
        {
            ImGui.Spacing();
            ImGui.Separator();
            ImGui.Spacing();
            ImGui.PushTextWrapPos(ImGui.GetFontSize() * 24f);
            ImGui.TextUnformatted(shown.Description);
            ImGui.PopTextWrapPos();
        }

        this.tooltipLastSize = ImGui.GetWindowSize();
        ImGui.EndTooltip();
    }

    private readonly record struct WebHitRect(float X, float Y, float Width, float Height)
    {
        public bool Contains(Vector2 pos) =>
            this.Width > 0f
            && this.Height > 0f
            && pos.X >= this.X
            && pos.Y >= this.Y
            && pos.X <= this.X + this.Width
            && pos.Y <= this.Y + this.Height;
    }
}
