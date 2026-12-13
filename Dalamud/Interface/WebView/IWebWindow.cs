using System;
using System.Collections.Generic;
using System.Numerics;
using System.Text.Json;
using System.Threading.Tasks;

using Dalamud.Interface.Windowing;

namespace Dalamud.Interface.WebView;

/// <summary>
/// Represents a top-level plugin web window aligned with <see cref="Window"/> properties.
/// </summary>
public interface IWebWindow : IDisposable
{
    /// <summary>Gets or sets the window title and unique identifier.</summary>
    string WindowName { get; set; }

    /// <summary>Gets or sets a value indicating whether the window is open.</summary>
    bool IsOpen { get; set; }

    /// <summary>Gets or sets a value indicating whether the window stays above peer windows.</summary>
    bool IsTopMost { get; set; }

    /// <summary>Gets or sets a value indicating whether pos/size are locked and ESC close is ignored.</summary>
    bool IsPinned { get; set; }

    /// <summary>Gets or sets a value indicating whether pointer input passes through the window.</summary>
    bool IsClickthrough { get; set; }

    /// <summary>Gets or sets the window opacity in the [0.2, 1.0] range.</summary>
    float Opacity { get; set; }

    /// <summary>Gets or sets a value indicating whether close hotkeys such as Escape close this window.</summary>
    bool RespectCloseHotkey { get; set; }

    /// <summary>Gets or sets a value indicating whether pinning is permitted.</summary>
    bool AllowPinning { get; set; }

    /// <summary>Gets or sets a value indicating whether clickthrough is permitted.</summary>
    bool AllowClickthrough { get; set; }

    /// <summary>Gets or sets whether the user can resize the window.</summary>
    bool AllowResize { get; set; }

    /// <summary>
    /// Gets or sets whether the native ImGui resize grip is shown; null auto-hides it on transparent or
    /// borderless windows.
    /// </summary>
    bool? ShowResizeGrip { get; set; }

    /// <summary>Gets or sets whether the host window title bar is shown.</summary>
    bool ShowTitleBar { get; set; }

    /// <summary>Gets or sets whether the host window outer border is shown.</summary>
    bool ShowBorder { get; set; }

    /// <summary>Gets or sets whether open/close fade animations are disabled.</summary>
    bool DisableFadeInFadeOut { get; set; }

    /// <summary>Gets or sets whether Dalamud background blur applies behind this window.</summary>
    bool AllowBackgroundBlur { get; set; }

    /// <summary>
    /// Gets or sets the per-window background blur override in [0.0, 1.0]; null inherits global setting.
    /// </summary>
    float? BackgroundBlurFactor { get; set; }

    /// <summary>Gets or sets whether the host window suppresses its default opaque background.</summary>
    bool TransparentBackground { get; set; }

    /// <summary>Gets or sets an optional override for user UI hide; null inherits plugin UiBuilder.</summary>
    bool? HideOnUserUiHide { get; set; }

    /// <summary>Gets or sets an optional override for cutscene hide; null inherits plugin UiBuilder.</summary>
    bool? HideInCutscenes { get; set; }

    /// <summary>Gets or sets an optional override for GPose hide; null inherits plugin UiBuilder.</summary>
    bool? HideInGpose { get; set; }

    /// <summary>Gets or sets minimum and maximum window size bounds.</summary>
    WindowSizeConstraints? SizeConstraints { get; set; }

    /// <summary>Gets or sets the window position in viewport coordinates.</summary>
    Vector2? Position { get; set; }

    /// <summary>Gets or sets the window size in logical pixels.</summary>
    Vector2? Size { get; set; }

    /// <summary>Gets the active FFXIV addon anchor, or null when unanchored.</summary>
    WebAddonAnchor? AddonAnchor { get; }

    /// <summary>Gets the active rendering mode backing this window.</summary>
    WebViewRenderMode ActiveMode { get; }

    /// <summary>Gets a value indicating whether the underlying WebView backend is ready.</summary>
    bool IsReady { get; }

    /// <summary>Occurs when the web page posts a JSON message to managed code.</summary>
    event Action<string>? MessageReceived;

    /// <summary>Occurs when the underlying WebView backend finishes initialization.</summary>
    event Action? Ready;

    /// <summary>
    /// Occurs when authoritative host window state (pinned, clickthrough, open, opacity, blur) changes.
    /// </summary>
    event Action? WindowStateChanged;

    /// <summary>Toggles window visibility, bringing an opened window to the front.</summary>
    void Toggle();

    /// <summary>Raises the window above peer windows.</summary>
    void BringToFront();

    /// <summary>Initiates a frameless drag gesture while left mouse button is held.</summary>
    void BeginDrag();

    /// <summary>Initiates a frameless resize gesture along the specified edge on left drag.</summary>
    /// <param name="edge">Edge token (`n`, `s`, `e`, `w`, `ne`, `nw`, `se`, `sw`).</param>
    void BeginResize(string edge = "se");

    /// <summary>Binds this window to follow an in-game FFXIV addon's screen position and visibility.</summary>
    /// <param name="anchor">Addon anchor specification.</param>
    void AnchorToAddon(WebAddonAnchor anchor);

    /// <summary>Binds this window to follow an in-game FFXIV addon by name.</summary>
    /// <param name="addonName">Exact FFXIV addon name (for example <c>PartyList</c>).</param>
    /// <param name="offset">Offset from the chosen anchor point in logical pixels.</param>
    /// <param name="anchor">Reference corner or center on the target addon.</param>
    /// <param name="index">1-based addon instance index.</param>
    /// <param name="hideWhenAddonHidden">Hide the web window when the addon is hidden or closed.</param>
    void AnchorToAddon(
        string addonName,
        Vector2 offset = default,
        WebAddonAnchorPoint anchor = WebAddonAnchorPoint.TopLeft,
        int index = 1,
        bool hideWhenAddonHidden = true);

    /// <summary>Detaches any active FFXIV addon anchor and restores free positioning.</summary>
    void ClearAddonAnchor();

    /// <summary>Opens the Chromium developer inspector window for this web view.</summary>
    void OpenDevTools();

    /// <summary>Closes the developer inspector window if one is open for this web view.</summary>
    void CloseDevTools();

    /// <summary>Configures surface-local regions that receive Dalamud DX11 background blur.</summary>
    /// <param name="regions">Local rectangles relative to the WebView surface, or null to clear.</param>
    void SetBlurRegions(IReadOnlyList<WebBlurRegion>? regions);

    /// <summary>Navigates the window to the specified URL.</summary>
    /// <param name="url">Destination HTTP/HTTPS/virtual-host URL.</param>
    void Navigate(string url);

    /// <summary>Loads raw HTML content directly into the window.</summary>
    /// <param name="htmlContent">Complete HTML document markup.</param>
    void NavigateToString(string htmlContent);

    /// <summary>Maps a virtual host name to a local directory on disk.</summary>
    /// <param name="hostName">Virtual host name without scheme.</param>
    /// <param name="folderPath">Local filesystem directory to expose read-only.</param>
    void MapVirtualHost(string hostName, string folderPath);

    /// <summary>Posts a JSON payload from managed code into the web document.</summary>
    /// <param name="json">JSON string payload.</param>
    void PostMessage(string json);

    /// <summary>Emits a stateless one-shot event to JavaScript listeners (<c>window.dalamud.events</c>).</summary>
    /// <param name="eventName">Event name.</param>
    /// <param name="payload">Optional JSON-serializable payload.</param>
    void Emit(string eventName, object? payload = null);

    /// <summary>Subscribes to stateless events emitted by JavaScript via <c>window.dalamud.events.emit</c>.</summary>
    /// <param name="eventName">Event name to listen for.</param>
    /// <param name="handler">Callback invoked with the cloned JSON payload.</param>
    /// <returns>An <see cref="IDisposable"/> handle that unsubscribes on disposal.</returns>
    IDisposable Listen(string eventName, Action<JsonElement> handler);

    /// <summary>Updates a named reactive state channel cached by the host and hydrated on reload.</summary>
    /// <param name="channel">Logical channel name exposed under window.dalamud.state.</param>
    /// <param name="value">JSON-serializable payload value, or null to clear the channel.</param>
    void SetState(string channel, object? value);

    /// <summary>Updates a binary shared-memory stream channel fetched via <c>window.dalamud.stream</c>.</summary>
    /// <param name="channel">Logical channel name.</param>
    /// <param name="payload">Raw binary payload bytes.</param>
    void PublishStream(string channel, ReadOnlySpan<byte> payload);

    /// <summary>Updates a named channel selecting either JSON IPC or binary Stream transport.</summary>
    /// <param name="channel">Logical channel name.</param>
    /// <param name="payload">UTF-8 JSON or raw binary payload bytes.</param>
    /// <param name="transport">Transport mechanism to use.</param>
    void SetState(string channel, ReadOnlySpan<byte> payload, WebStateTransport transport);

    /// <summary>Registers an async RPC command handler invoked via window.dalamud.invoke.</summary>
    /// <param name="name">Command name.</param>
    /// <param name="handler">Async handler returning an optional JSON-serializable result.</param>
    void RegisterCommand(string name, Func<JsonElement, Task<object?>> handler);

    /// <summary>Registers a synchronous RPC command handler invoked via window.dalamud.invoke.</summary>
    /// <param name="name">Command name.</param>
    /// <param name="handler">Synchronous handler returning an optional JSON-serializable result.</param>
    void RegisterCommand(string name, Func<JsonElement, object?> handler);

    /// <summary>Unregisters a previously registered RPC command handler.</summary>
    /// <param name="name">Command name to remove.</param>
    void UnregisterCommand(string name);
}
