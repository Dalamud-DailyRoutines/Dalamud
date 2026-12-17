using System.Collections.Generic;
using System.Numerics;
using System.Threading;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.ImGuiBackend.Renderers;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Interface.Windowing;

namespace Dalamud.Interface.WebView.Internal;

internal sealed partial class WebViewInGameWindow
{
    private sealed class InnerImGuiWebWindow : Window, IDevToolsHostWindow
    {
        private readonly WebViewInGameWindow     owner;
        private WebViewPointerState pointer;
        private readonly Dictionary<int, float>  backdropHoverLerp = new();
        private          ImRaii.StyleDisposable? preDrawStyle;
        private          ImRaii.ColorDisposable? preDrawColors;
        private          Vector2                 lastLocalMousePos = new(-1f, -1f);
        private          Vector2                 lastCanvasScreenPos;
        private          Vector2                 lastCanvasSize;
        private          Vector2                 lastClickLocalPos = new(40f, 60f);
        private          Vector2?                lastWindowPos;
        private          Vector2?                lastWindowSize;
        private          Vector2                 dragStartMousePos;
        private          Vector2                 dragStartWinPos;
        private          Vector2                 resizeStartMousePos;
        private          Vector2                 resizeStartWinPos;
        private          Vector2                 resizeStartWinSize;
        private          float                   resizeGripHoverLerp;
        private          string?                 pendingResizeEdge;
        private          string                  activeResizeEdge = "se";
        private          int                     pendingDragStart;
        private          bool                    isDragging;
        private          bool                    isResizing;
        private          bool                    dynamicPassthroughActive;
        private          bool                    mouseCapturedByWeb;
        private          bool                    externalDragInProgress;
        private          bool                    anyMouseDownLastFrame;
        private          bool                    lastObservedTopMost;
        private          bool                    lastObservedPinned;
        private          bool                    lastObservedClickthrough;
        private          bool                    lastObservedAllowResize;
        private          bool                    lastObservedOpen;
        private          bool                    lastObservedFocused;
        private          bool                    lastObservedExternalViewport;
        private          float?                  lastObservedAlpha;
        private          float?                  lastObservedBlurFactor;
        private          bool                    clearPosNextPostDraw;
        private          bool                    clearSizeNextPostDraw;
        private          bool                    captureActive;
        private          bool                    canvasDrawn;
        private          int                     hiddenFlag;

        public InnerImGuiWebWindow(WebViewInGameWindow owner, WebWindowOptions options)
            : base
            (
                options.Title,
                (options.ShowTitleBar ?
                     ImGuiWindowFlags.None :
                     ImGuiWindowFlags.NoTitleBar) |
                (options.TransparentBackground ?
                     ImGuiWindowFlags.NoBackground :
                     ImGuiWindowFlags.None) |
                (options.AllowResize ?
                     ImGuiWindowFlags.None :
                     ImGuiWindowFlags.NoResize)    |
                ImGuiWindowFlags.NoScrollbar       |
                ImGuiWindowFlags.NoScrollWithMouse |
                (options.RememberLayout ?
                     ImGuiWindowFlags.None :
                     ImGuiWindowFlags.NoSavedSettings)
            )
        {
            this.owner                = owner;
            this.AllowBackgroundBlur  = options.AllowBackgroundBlur;
            this.DisableFadeInFadeOut = options.DisableFadeInFadeOut;
            this.Size                 = options.InitialSize;
            this.SizeCondition        = ImGuiCond.FirstUseEver;
            this.SizeConstraints = options.SizeConstraints ??
                                   new WindowSizeConstraints
                                   {
                                       MinimumSize = new Vector2(240f,           160f),
                                       MaximumSize = new Vector2(float.MaxValue, float.MaxValue)
                                   };
        }

        public bool AllowDrawForUiState { get; set; } = true;

        public bool IsHidden
        {
            get => Volatile.Read(ref this.hiddenFlag) != 0;
            set => Volatile.Write(ref this.hiddenFlag, value ? 1 : 0);
        }

        public bool HasWebFocus { get; private set; }

        public bool IsExternalViewport { get; private set; }

        public void ApplyTitleBarVisible(bool showTitleBar)
        {
            if (showTitleBar)
                this.Flags &= ~ImGuiWindowFlags.NoTitleBar;
            else
                this.Flags |= ImGuiWindowFlags.NoTitleBar;
        }

        public void ApplyTransparentBackground(bool transparent)
        {
            if (transparent)
                this.Flags |= ImGuiWindowFlags.NoBackground;
            else
                this.Flags &= ~ImGuiWindowFlags.NoBackground;
        }

        public void ApplyResizable(bool allow)
        {
            if (allow)
            {
                this.Flags &= ~ImGuiWindowFlags.NoResize;
            }
            else
            {
                this.Flags |= ImGuiWindowFlags.NoResize;
                Volatile.Write(ref this.pendingResizeEdge, null);
                this.isResizing = false;
            }
        }

        public void OpenDevToolsFromHost() => this.owner.OpenDevTools();

        public void ApplyDynamicPassthrough(bool passthrough)
        {
            if (this.dynamicPassthroughActive == passthrough)
                return;

            this.dynamicPassthroughActive = passthrough;
            if (passthrough)
                this.owner.ClearWebFocusAndIME();
            const ImGuiWindowFlags passthroughFlags = ImGuiWindowFlags.NoInputs | ImGuiWindowFlags.NoMouseInputs | ImGuiWindowFlags.NoScrollWithMouse;
            if (passthrough)
                this.Flags |= passthroughFlags;
            else
                this.Flags &= ~passthroughFlags;
        }

        public void ResetFocus()
        {
            this.HasWebFocus = false;
            this.mouseCapturedByWeb = false;
            if (this.pointer.HasCapture)
            {
                for (var button = 0; button < 3; button++)
                {
                    if (this.pointer.Release(button))
                        this.owner.Surface.ForwardPointerButton(button, false, this.lastLocalMousePos);
                }
            }

            this.LeaveCanvas();
        }

        private void LeaveCanvas()
        {
            if (this.lastLocalMousePos.X < 0f)
                return;

            this.lastLocalMousePos = new Vector2(-1f, -1f);
            this.owner.Surface.ForwardPointerMove(this.lastLocalMousePos);
        }

        public void StartFramelessDrag() => Volatile.Write(ref this.pendingDragStart, 1);

        public void StartFramelessResize(string edge)
        {
            var token = edge?.Trim().ToLowerInvariant();
            var normalized = token switch
            {
                "n" or "s" or "e" or "w" or "ne" or "nw" or "se" or "sw" => token,
                _                                                        => "se"
            };
            Volatile.Write(ref this.pendingResizeEdge, normalized);
        }

        public void SyncObservedState()
        {
            this.lastObservedTopMost          = this.IsTopMost;
            this.lastObservedPinned           = this.IsPinned;
            this.lastObservedClickthrough     = this.IsClickthrough;
            this.lastObservedAllowResize      = this.owner.allowResize;
            this.lastObservedOpen             = this.IsOpen;
            this.lastObservedFocused          = this.IsFocused;
            this.lastObservedExternalViewport = this.IsExternalViewport;
            this.lastObservedAlpha            = this.owner.windowHost?.InternalAlpha;
            this.lastObservedBlurFactor       = this.owner.windowHost?.InternalBlurFactorOverride;
        }

        public override bool DrawConditions()
        {
            if (this.IsHidden || !this.AllowDrawForUiState)
            {
                this.owner.ClearWebFocusAndIME();
                return false;
            }

            return true;
        }

        public Vector2? CurrentPosition => this.Position ?? this.lastWindowPos;

        public Vector2? CurrentSize => this.Size ?? this.lastWindowSize;

        public Vector2 GetIMEAnchorScreenPos(Vector2? caretLocalPos) =>
            this.lastCanvasScreenPos + (caretLocalPos ?? this.lastClickLocalPos + new Vector2(0f, 18f));

        public void SetOneShotPosition(Vector2? value)
        {
            if (value.HasValue)
            {
                this.Position             = value;
                this.PositionCondition    = ImGuiCond.Always;
                this.clearPosNextPostDraw = true;
            }
            else
            {
                this.Position             = null;
                this.PositionCondition    = ImGuiCond.FirstUseEver;
                this.clearPosNextPostDraw = false;
            }
        }

        public void SetOneShotSize(Vector2? value)
        {
            if (value.HasValue)
            {
                this.Size                  = value;
                this.SizeCondition         = ImGuiCond.Always;
                this.clearSizeNextPostDraw = true;
            }
            else
            {
                this.Size                  = null;
                this.SizeCondition         = ImGuiCond.FirstUseEver;
                this.clearSizeNextPostDraw = false;
            }
        }

        public override void OnClose()
        {
            Volatile.Write(ref this.pendingDragStart,  0);
            Volatile.Write(ref this.pendingResizeEdge, null);
            this.isDragging = false;
            this.isResizing = false;
            this.owner.ClearWebFocusAndIME();

            if (!this.captureActive)
                return;

            this.captureActive = false;
            this.owner.Surface.SetCaptureActive(false);
        }

        public override void PreDraw()
        {
            this.canvasDrawn = false;

            var io           = ImGui.GetIO();
            var anyMouseDown = ImGui.IsMouseDown(ImGuiMouseButton.Left) || ImGui.IsMouseDown(ImGuiMouseButton.Right) || ImGui.IsMouseDown(ImGuiMouseButton.Middle);

            var localPos = io.MousePos - this.lastCanvasScreenPos;
            var inCanvas = this.lastCanvasSize is { X: > 1f, Y: > 1f } &&
                           localPos is { X: >= 0f, Y: >= 0f }          &&
                           localPos.X <= this.lastCanvasSize.X         &&
                           localPos.Y <= this.lastCanvasSize.Y;

            var overInteractive = inCanvas && ContainsHitRect(Volatile.Read(ref this.owner.interactiveRegions), localPos);
            var overPassthrough = inCanvas && ContainsHitRect(Volatile.Read(ref this.owner.passthroughRegions), localPos);

            if (!anyMouseDown)
            {
                // Keep the release frame routed to the owner of the press.
                this.mouseCapturedByWeb     = this.pointer.HasCapture;
                this.externalDragInProgress = false;
            }
            else if (!this.anyMouseDownLastFrame)
            {
                // Claim a fresh press for web only if pointer starts inside an active region.
                var startsOnWeb = inCanvas &&
                                  (this.IsClickthrough ?
                                       overInteractive :
                                       !this.isDragging && !this.isResizing && (!overPassthrough || overInteractive));
                this.mouseCapturedByWeb     = startsOnWeb;
                this.externalDragInProgress = !startsOnWeb;
            }

            if (this.IsClickthrough)
            {
                var bypass = this.mouseCapturedByWeb || (overInteractive && !this.externalDragInProgress);
                this.owner.windowHost?.ClickthroughBypassActive = bypass;

                this.ApplyDynamicPassthrough(false);
            }
            else
            {
                this.owner.windowHost?.ClickthroughBypassActive = false;

                var wantPassthrough = !this.isDragging && overPassthrough && !overInteractive && !this.mouseCapturedByWeb;
                this.ApplyDynamicPassthrough(wantPassthrough);
            }

            this.anyMouseDownLastFrame = anyMouseDown;

            if (Interlocked.Exchange(ref this.pendingDragStart, 0) != 0 && !this.IsPinned && !this.IsClickthrough && ImGui.IsMouseDown(ImGuiMouseButton.Left))
            {
                this.isDragging        = true;
                this.dragStartMousePos = io.MousePos;
                this.dragStartWinPos   = this.lastWindowPos ?? this.Position ?? Vector2.Zero;
            }

            if (this.isDragging)
            {
                if (!this.IsPinned && !this.IsClickthrough && ImGui.IsMouseDown(ImGuiMouseButton.Left))
                {
                    var delta = io.MousePos - this.dragStartMousePos;
                    this.Position             = this.dragStartWinPos + delta;
                    this.PositionCondition    = ImGuiCond.Always;
                    this.clearPosNextPostDraw = false;
                }
                else
                {
                    this.isDragging           = false;
                    this.clearPosNextPostDraw = true;
                }
            }

            if (Interlocked.Exchange(ref this.pendingResizeEdge, null) is { } nextEdge &&
                !this.IsPinned                                                         &&
                !this.IsClickthrough                                                   &&
                this.owner.allowResize                                                 &&
                ImGui.IsMouseDown(ImGuiMouseButton.Left))
            {
                this.isResizing          = true;
                this.activeResizeEdge    = nextEdge;
                this.resizeStartMousePos = io.MousePos;
                this.resizeStartWinPos   = this.lastWindowPos  ?? this.Position ?? Vector2.Zero;
                this.resizeStartWinSize  = this.lastWindowSize ?? this.Size     ?? new Vector2(640f, 480f);
            }

            if (this.isResizing)
            {
                if (!this.IsPinned && !this.IsClickthrough && this.owner.allowResize && ImGui.IsMouseDown(ImGuiMouseButton.Left))
                {
                    var delta   = io.MousePos - this.resizeStartMousePos;
                    var minSize = this.SizeConstraints?.MinimumSize ?? new Vector2(240f,           160f);
                    var maxSize = this.SizeConstraints?.MaximumSize ?? new Vector2(float.MaxValue, float.MaxValue);
                    var hasE    = this.activeResizeEdge.Contains('e');
                    var hasW    = this.activeResizeEdge.Contains('w');
                    var hasS    = this.activeResizeEdge.Contains('s');
                    var hasN    = this.activeResizeEdge.Contains('n');

                    var rawW  = this.resizeStartWinSize.X + (hasE ? delta.X : hasW ? -delta.X : 0f);
                    var rawH  = this.resizeStartWinSize.Y + (hasS ? delta.Y : hasN ? -delta.Y : 0f);
                    var nextW = Math.Clamp(rawW, minSize.X, maxSize.X);
                    var nextH = Math.Clamp(rawH, minSize.Y, maxSize.Y);
                    this.Size                  = new Vector2(nextW, nextH);
                    this.SizeCondition         = ImGuiCond.Always;
                    this.clearSizeNextPostDraw = false;

                    if (hasW || hasN)
                    {
                        var nextX = hasW ?
                                        this.resizeStartWinPos.X + (this.resizeStartWinSize.X - nextW) :
                                        this.resizeStartWinPos.X;
                        var nextY = hasN ?
                                        this.resizeStartWinPos.Y + (this.resizeStartWinSize.Y - nextH) :
                                        this.resizeStartWinPos.Y;
                        this.Position             = new Vector2(nextX, nextY);
                        this.PositionCondition    = ImGuiCond.Always;
                        this.clearPosNextPostDraw = false;
                    }
                }
                else
                {
                    this.isResizing            = false;
                    this.clearSizeNextPostDraw = true;
                    if (this.activeResizeEdge.Contains('w') || this.activeResizeEdge.Contains('n'))
                        this.clearPosNextPostDraw = true;
                }
            }

            // Show native bottom-right ResizeGrip only on solid bordered frames with smooth hover fade.
            var showNativeGrip = (this.owner.showResizeGrip ?? (!this.owner.transparentBackground && this.owner.showBorder)) &&
                                 this.owner.allowResize                                                                      &&
                                 !this.IsPinned                                                                              &&
                                 !this.IsClickthrough;

            if (!showNativeGrip)
            {
                this.resizeGripHoverLerp = 0f;
                this.preDrawColors = ImRaii.PushColor(ImGuiCol.ResizeGrip, Vector4.Zero)
                                           .Push(ImGuiCol.ResizeGripHovered, Vector4.Zero)
                                           .Push(ImGuiCol.ResizeGripActive,  Vector4.Zero);
            }
            else
            {
                var corner     = (this.lastWindowPos ?? Vector2.Zero) + (this.lastWindowSize ?? Vector2.Zero);
                var nearCorner = this.isResizing || (this.lastWindowSize.HasValue && Vector2.Distance(io.MousePos, corner) <= 36f);
                var step       = Math.Clamp(Math.Clamp(io.DeltaTime, 0.001f, 0.05f) * 12f, 0f, 1f);
                this.resizeGripHoverLerp += ((nearCorner ?
                                                  1f :
                                                  0f) -
                                             this.resizeGripHoverLerp) *
                                            step;
                if (!nearCorner && this.resizeGripHoverLerp < 0.001f)
                    this.resizeGripHoverLerp = 0f;

                var styleColors  = ImGui.GetStyle().Colors;
                var baseGrip     = styleColors[(int)ImGuiCol.ResizeGrip];
                var baseHovered  = styleColors[(int)ImGuiCol.ResizeGripHovered];
                var gripAlpha    = baseGrip.W    * (0.18f + (0.82f * this.resizeGripHoverLerp));
                var hoveredAlpha = baseHovered.W * (0.35f + (0.65f * this.resizeGripHoverLerp));
                this.preDrawColors = ImRaii.PushColor(ImGuiCol.ResizeGrip, baseGrip with { W = gripAlpha })
                                           .Push(ImGuiCol.ResizeGripHovered, baseHovered with { W = hoveredAlpha });
            }

            // WindowHost handles internal alpha pushing via InternalAlpha; only override padding and border here.
            var style = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, Vector2.Zero);
            if (!this.owner.showBorder)
                style.Push(ImGuiStyleVar.WindowBorderSize, 0f);
            this.preDrawStyle = style;
        }

        public bool HitsInteractiveRegion(Vector2 position)
        {
            if (!this.canvasDrawn || this.IsExternalViewport || this.externalDragInProgress || !this.InhibitAtkCollision)
                return false;

            var local = position - this.lastCanvasScreenPos;
            return local.X >= 0 && local.Y >= 0 && local.X < this.lastCanvasSize.X && local.Y < this.lastCanvasSize.Y &&
                   ContainsHitRect(Volatile.Read(ref this.owner.interactiveRegions), local);
        }

        private static bool ContainsHitRect(WebHitRect[]? rects, Vector2 pos)
        {
            if (rects is null || rects.Length == 0)
                return false;

            foreach (ref readonly var rect in rects.AsSpan())
            {
                if (rect.Contains(pos))
                    return true;
            }

            return false;
        }

        public override void PostDraw()
        {
            this.preDrawStyle?.Dispose();
            this.preDrawStyle = null;
            this.preDrawColors?.Dispose();
            this.preDrawColors = null;

            // A collapsed window skips Draw but still runs PostDraw after WindowHost updates focus.
            if ((this.HasWebFocus || this.pointer.HasCapture) && (!this.canvasDrawn || !this.IsFocused))
                this.owner.ClearWebFocusAndIME();
            else if (!this.canvasDrawn)
                this.LeaveCanvas();

            if (this.clearPosNextPostDraw)
            {
                this.clearPosNextPostDraw = false;
                this.Position             = null;
                this.PositionCondition    = ImGuiCond.FirstUseEver;
            }

            if (this.clearSizeNextPostDraw)
            {
                this.clearSizeNextPostDraw = false;
                this.Size                  = null;
                this.SizeCondition         = ImGuiCond.FirstUseEver;
            }
        }

        public override void Draw()
        {
            this.lastWindowPos      = ImGui.GetWindowPos();
            this.lastWindowSize     = ImGui.GetWindowSize();
            this.IsExternalViewport = ImGui.GetWindowViewport().ID != ImGui.GetMainViewport().ID;

            var currentAlpha = this.owner.windowHost?.InternalAlpha;
            var currentBlur  = this.owner.windowHost?.InternalBlurFactorOverride;

            if (this.lastObservedTopMost          != this.IsTopMost             ||
                this.lastObservedPinned           != this.IsPinned              ||
                this.lastObservedClickthrough     != this.IsClickthrough        ||
                this.lastObservedAllowResize      != this.owner.allowResize     ||
                this.lastObservedOpen             != this.IsOpen                ||
                this.lastObservedFocused          != this.IsFocused             ||
                this.lastObservedExternalViewport != this.IsExternalViewport    ||
                !NullableFloatEquals(this.lastObservedAlpha,      currentAlpha) ||
                !NullableFloatEquals(this.lastObservedBlurFactor, currentBlur))
            {
                this.owner.SyncLifecycleState(forceNotifyWindowState: true);
            }

            if (!this.captureActive)
            {
                this.captureActive = true;
                this.owner.Surface.SetCaptureActive(true);
            }

            var avail = ImGui.GetContentRegionAvail();

            if (avail.X < 64f || avail.Y < 64f)
                return;

            var targetW = (int)MathF.Floor(avail.X);
            var targetH = (int)MathF.Floor(avail.Y);
            this.lastCanvasSize = new Vector2(targetW, targetH);
            this.owner.Surface.Resize(targetW, targetH);

            var cursorStart = ImGui.GetCursorScreenPos();
            this.lastCanvasScreenPos = cursorStart;
            this.DrawBackdropRegions(cursorStart);

            var hasValidContent = this.owner.Surface.TryGetFrameSnapshot
            (
                out var frameHandle,
                out var contentSize,
                out var uvMax
            );
            var drawW = hasValidContent ?
                            MathF.Min(targetW, contentSize.X) :
                            targetW;
            var drawH = hasValidContent ?
                            MathF.Min(targetH, contentSize.Y) :
                            targetH;
            var effectiveBgRgba = Volatile.Read(ref this.owner.hasDomBackgroundColor) == 1 ?
                                      Volatile.Read(ref this.owner.domBackgroundColorRgba) :
                                      this.owner.backgroundColorRgba;

            // Fill any 1-frame resize growth gap with DOM/theme background instead of dark backing.
            if (!this.owner.transparentBackground && (effectiveBgRgba & 0xFF) > 0)
            {
                var bgColor  = RgbaToImGuiAbgr(effectiveBgRgba);
                var drawList = ImGui.GetWindowDrawList();

                if (!hasValidContent)
                {
                    drawList.AddRectFilled(cursorStart, cursorStart + new Vector2(targetW, targetH), bgColor);
                }
                else
                {
                    if (drawW < targetW)
                    {
                        drawList.AddRectFilled
                        (
                            cursorStart + new Vector2(drawW,   0f),
                            cursorStart + new Vector2(targetW, targetH),
                            bgColor
                        );
                    }

                    if (drawH < targetH)
                    {
                        drawList.AddRectFilled
                        (
                            cursorStart + new Vector2(0f,    drawH),
                            cursorStart + new Vector2(drawW, targetH),
                            bgColor
                        );
                    }
                }
            }

            if (hasValidContent)
            {
                var uv1 = new Vector2
                (
                    uvMax.X * (drawW / contentSize.X),
                    uvMax.Y * (drawH / contentSize.Y)
                );
                ImGui.Image(frameHandle, new Vector2(drawW, drawH), Vector2.Zero, uv1);
            }

            ImGui.SetCursorScreenPos(cursorStart);
            _ = ImGui.InvisibleButton
            (
                "##dalamud_webview_hit",
                new Vector2(targetW, targetH),
                ImGuiButtonFlags.MouseButtonLeft | ImGuiButtonFlags.MouseButtonRight | ImGuiButtonFlags.MouseButtonMiddle
            );

            this.canvasDrawn = true;
            var hovered = ImGui.IsItemHovered();

            var blocked = (this.owner.IsClickthrough && this.owner.windowHost?.ClickthroughBypassActive != true)
                          || this.dynamicPassthroughActive || this.externalDragInProgress;
            hovered &= !blocked;
            var io = ImGui.GetIO();
            ImGuiMouseButton? clickedButton =
                ImGui.IsMouseClicked(ImGuiMouseButton.Left) ? ImGuiMouseButton.Left :
                ImGui.IsMouseClicked(ImGuiMouseButton.Right) ? ImGuiMouseButton.Right :
                ImGui.IsMouseClicked(ImGuiMouseButton.Middle) ? ImGuiMouseButton.Middle : null;

            // A same-frame entry and click can still see last frame's NoInputs.
            if (clickedButton is { } button && !hovered && !blocked && this.mouseCapturedByWeb &&
                this.owner.HitsTopmostOverlay(io.MousePos) && !ImGui.IsAnyItemActive() &&
                !ImGui.IsWindowHovered(ImGuiHoveredFlags.AnyWindow) &&
                !ImGui.IsPopupOpen(string.Empty, ImGuiPopupFlags.AnyPopupId | ImGuiPopupFlags.AnyPopupLevel))
            {
                // InvisibleButton missed the press. Claim it using ImGui's button
                // index (CEF orders the right and middle buttons differently).
                var context = ImGui.GetCurrentContext();
                ImGui.SetWindowFocus();
                ImGuiP.SetActiveID(context.LastItemData.ID, ImGuiP.GetCurrentWindow());
                context.ActiveIdMouseButton = (int)button;
                io.MouseDownOwned[(int)button] = true;
                io.MouseDownOwnedUnlessPopupClose[(int)button] = true;

                // The Win32 backend clears held buttons before NewFrame if capture is false.
                io.WantCaptureMouse = true;
                hovered = true;
            }

            if (hovered && (ImGui.IsItemActivated() || clickedButton.HasValue))
                this.HasWebFocus = true;

            var localPos = io.MousePos - cursorStart;
            var anyButtonDown = this.pointer.HasCapture;
            var clampedPos = new Vector2
            (
                Math.Clamp(localPos.X, 0f, Math.Max(0, targetW - 1)),
                Math.Clamp(localPos.Y, 0f, Math.Max(0, targetH - 1))
            );

            if ((hovered || anyButtonDown) && clampedPos != this.lastLocalMousePos)
            {
                this.lastLocalMousePos = clampedPos;
                this.owner.Surface.ForwardPointerMove(clampedPos);
            }

            this.ForwardButtonState(0, ImGuiMouseButton.Left,   hovered, clampedPos);
            this.ForwardButtonState(1, ImGuiMouseButton.Middle, hovered, clampedPos);
            this.ForwardButtonState(2, ImGuiMouseButton.Right,  hovered, clampedPos);

            if (!hovered && !this.pointer.HasCapture)
                this.LeaveCanvas();

            if (hovered && (MathF.Abs(io.MouseWheel) > float.Epsilon || MathF.Abs(io.MouseWheelH) > float.Epsilon))
            {
                this.owner.Surface.SyncPointerPosition(clampedPos);
                this.owner.Surface.ForwardMouseWheel(new Vector2(io.MouseWheelH, io.MouseWheel));
            }
        }

        private void DrawBackdropRegions(Vector2 cursorStart)
        {
            var drawList      = ImGui.GetWindowDrawList();
            var manualRegions = Volatile.Read(ref this.owner.blurRegions);

            if (manualRegions is { Length: > 0 })
            {
                foreach (ref readonly var r in manualRegions.AsSpan())
                {
                    if (r.Width <= 1f || r.Height <= 1f || r.BlurStrength <= 0.01f)
                        continue;

                    var min = cursorStart + new Vector2(r.X,     r.Y);
                    var max = min         + new Vector2(r.Width, r.Height);
                    ImGuiHelpers.AddBlurBehind
                    (
                        drawList,
                        min,
                        max,
                        r.BlurStrength,
                        r.Rounding,
                        r.TintColor,
                        default,
                        r.NoiseOpacity
                    );
                }

                return;
            }

            var domRegions = Volatile.Read(ref this.owner.domBackdropRegions);
            if (domRegions is not { Length: > 0 })
                return;

            var io       = ImGui.GetIO();
            var time     = (float)ImGui.GetTime();
            var dt       = Math.Clamp(io.DeltaTime, 0.001f, 0.05f);
            var step     = Math.Clamp(dt * 12f,     0f,     1f);
            var mousePos = io.MousePos;

            for (var i = 0; i < domRegions.Length; i++)
            {
                ref readonly var r = ref domRegions[i];
                if (r.Width <= 1f || r.Height <= 1f)
                    continue;

                var min = cursorStart + new Vector2(r.X,     r.Y);
                var max = min         + new Vector2(r.Width, r.Height);

                if (r.Kind == WebBackdropMaterialKind.Acrylic)
                {
                    if (r.Strength <= 0.01f)
                        continue;

                    ImGuiHelpers.AddBlurBehindCorners
                    (
                        drawList,
                        min,
                        max,
                        r.Strength,
                        r.Rounding,
                        default,
                        default,
                        r.Noise,
                        r.Corners
                    );
                    continue;
                }

                var isHovered = mousePos.X >= min.X && mousePos.Y >= min.Y && mousePos.X <= max.X && mousePos.Y <= max.Y;
                this.backdropHoverLerp.TryGetValue(i, out var prevHover);
                var nextHover = prevHover +
                                (((isHovered ?
                                       1f :
                                       0f) -
                                  prevHover) *
                                 step);
                if (!isHovered && nextHover < 0.001f)
                    nextHover = 0f;
                this.backdropHoverLerp[i] = nextHover;

                var effectKind = r.Kind switch
                {
                    WebBackdropMaterialKind.Glass    => BackdropEffectKind.Glass,
                    WebBackdropMaterialKind.Gaussian => BackdropEffectKind.Gaussian,
                    _                                => BackdropEffectKind.Custom
                };

                ImGuiHelpers.AddBackdropEffect
                (
                    drawList,
                    min,
                    max,
                    effectKind,
                    r.CustomEffectId,
                    r.Rounding,
                    r.Strength,
                    r.Refraction,
                    r.Chroma,
                    r.EdgeWidth,
                    time,
                    nextHover,
                    r.GlowStrength,
                    r.GlowRadius,
                    r.GlowColor,
                    r.MaterialId,
                    r.LiquidWarp,
                    r.TintStrength,
                    r.TintColor,
                    mousePos,
                    r.Corners
                );
            }
        }

        private static uint RgbaToImGuiAbgr(uint rgba)
        {
            var r = (rgba >> 24) & 0xFF;
            var g = (rgba >> 16) & 0xFF;
            var b = (rgba >> 8)  & 0xFF;
            var a = rgba         & 0xFF;
            return (a << 24) | (b << 16) | (g << 8) | r;
        }

        private void ForwardButtonState(int buttonIndex, ImGuiMouseButton imButton, bool hovered, Vector2 localPos)
        {
            if (this.pointer.Press(buttonIndex, hovered && ImGui.IsMouseClicked(imButton)))
            {
                if (buttonIndex == 0)
                    this.lastClickLocalPos = localPos;
                this.owner.Surface.ForwardPointerButton(buttonIndex, true, localPos);
            }
            else if (!ImGui.IsMouseDown(imButton) && this.pointer.Release(buttonIndex))
            {
                this.owner.Surface.ForwardPointerButton(buttonIndex, false, localPos);
            }
        }
    }
}
