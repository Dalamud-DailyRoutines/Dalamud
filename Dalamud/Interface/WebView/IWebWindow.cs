using System.Collections.Generic;
using System.Numerics;
using System.Threading;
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

    /// <summary>
    /// Gets or sets a value indicating whether the window is hidden in warm standby while <see cref="IsOpen"/>
    /// remains <see langword="true"/>. A hidden open window pauses rendering and stays exempt from idle GC.
    /// </summary>
    bool IsHidden { get; set; }

    /// <summary>
    /// Gets a value indicating whether the backing CEF surface has not been materialized yet or has been reclaimed.
    /// </summary>
    bool IsDormant { get; }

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

    /// <summary>
    /// Gets or sets a value indicating whether audio from this window's page is muted. The page keeps running
    /// while the window is closed or hidden, so mute it here if it should not be heard in the background.
    /// </summary>
    bool IsAudioMuted { get; set; }

    /// <summary>Gets or sets an optional override for user UI hide; null inherits plugin UiBuilder.</summary>
    bool? HideOnUserUiHide { get; set; }

    /// <summary>Gets or sets an optional override for cutscene hide; null inherits plugin UiBuilder.</summary>
    bool? HideInCutscenes { get; set; }

    /// <summary>Gets or sets an optional override for GPose hide; null inherits plugin UiBuilder.</summary>
    bool? HideInGpose { get; set; }

    /// <summary>Gets or sets whether global WebView theme tokens are applied to this window.</summary>
    bool FollowGlobalTheme { get; set; }

    /// <summary>Gets or sets minimum and maximum window size bounds.</summary>
    WindowSizeConstraints? SizeConstraints { get; set; }

    /// <summary>Gets or sets the window position in viewport coordinates.</summary>
    Vector2? Position { get; set; }

    /// <summary>Gets or sets the window size in logical pixels.</summary>
    Vector2? Size { get; set; }

    /// <summary>Gets a value indicating whether the underlying WebView backend is ready.</summary>
    bool IsReady { get; }

    /// <summary>
    /// Gets a value indicating whether the window is currently visible in game (open, not hidden by
    /// <see cref="IsHidden"/>, and permitted by UI hide, cutscene, and GPose visibility rules).
    /// </summary>
    bool IsVisible { get; }

    /// <summary>Gets a value indicating whether the window currently holds keyboard/input focus.</summary>
    bool IsFocused { get; }

    /// <summary>Gets the bidirectional messaging, reactive state, stream, and RPC bridge for this window.</summary>
    IWebViewBridge Bridge { get; }

    /// <summary>Occurs when the underlying WebView backend finishes initialization.</summary>
    event Action? Ready;

    /// <summary>
    /// Occurs when <see cref="IsOpen"/> transitions from <see langword="false"/> to <see langword="true"/>.
    /// </summary>
    event Action? Opened;

    /// <summary>
    /// Occurs when <see cref="IsOpen"/> transitions from <see langword="true"/> to <see langword="false"/>.
    /// </summary>
    event Action? Closed;

    /// <summary>Occurs when <see cref="IsVisible"/> changes.</summary>
    event Action<bool>? VisibilityChanged;

    /// <summary>Occurs when <see cref="IsFocused"/> changes.</summary>
    event Action<bool>? FocusChanged;

    /// <summary>
    /// Occurs when authoritative host window state (pinned, clickthrough, open, opacity, blur) changes.
    /// </summary>
    event Action? WindowStateChanged;

    /// <summary>Toggles window visibility, bringing an opened window to the front.</summary>
    void Toggle();

    /// <summary>
    /// Reclaims the backing CEF surface and GPU textures immediately when <see cref="IsOpen"/> is
    /// <see langword="false"/>. Has no effect while <see cref="IsOpen"/> is <see langword="true"/> or dormant.
    /// </summary>
    void ReclaimSurface();

    /// <summary>Toggles <see cref="IsAudioMuted"/>.</summary>
    void ToggleAudioMute();

    /// <summary>Raises the window above peer windows.</summary>
    void BringToFront();

    /// <summary>Initiates a frameless drag gesture while left mouse button is held.</summary>
    void BeginDrag();

    /// <summary>Initiates a frameless resize gesture along the specified edge on left drag.</summary>
    /// <param name="edge">Edge token (`n`, `s`, `e`, `w`, `ne`, `nw`, `se`, `sw`).</param>
    void BeginResize(string edge = "se");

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

    /// <summary>
    /// Registers a custom resource handler serving requests under <c>https://dalamud.local/res/&lt;prefix&gt;/...</c>.
    /// </summary>
    /// <param name="prefix">Logical path prefix (for example <c>textures</c> or <c>assets</c>).</param>
    /// <param name="handler">Async callback returning a response, or null for HTTP 404.</param>
    void RegisterResourceHandler
    (
        string                                                                       prefix,
        Func<WebResourceRequest, CancellationToken, ValueTask<WebResourceResponse?>> handler
    );

    /// <summary>Unregisters a previously registered custom resource handler prefix.</summary>
    /// <param name="prefix">Logical path prefix to remove.</param>
    /// <returns><c>true</c> if a matching handler was removed.</returns>
    bool UnregisterResourceHandler(string prefix);
}
