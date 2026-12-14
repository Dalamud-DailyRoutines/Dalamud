using System;
using System.Numerics;

using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Textures.TextureWraps;

using TerraFX.Interop.DirectX;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Internal surface contract shared by in-game WebView renderers.
/// </summary>
internal unsafe interface IInternalInGameSurface : IDisposable
{
    /// <summary>Gets the active rendering mode used by this surface.</summary>
    WebViewRenderMode ActiveMode { get; }

    /// <summary>Gets the current DX11 texture wrap for rendering inside ImGui, or null before initialization.</summary>
    IDalamudTextureWrap? Texture { get; }

    /// <summary>Gets the current surface pixel dimensions.</summary>
    Vector2 Size { get; }

    /// <summary>Gets a value indicating whether the underlying WebView backend is ready.</summary>
    bool IsReady { get; }

    /// <summary>Occurs when the web page sends a JSON message.</summary>
    event Action<string>? MessageReceived;

    /// <summary>Occurs when the underlying WebView backend finishes initialization.</summary>
    event Action? Ready;

    /// <summary>Navigates the surface to the specified URL.</summary>
    /// <param name="url">Destination HTTP/HTTPS/virtual-host URL.</param>
    void Navigate(string url);

    /// <summary>Loads raw HTML content directly into the surface.</summary>
    /// <param name="htmlContent">Complete HTML document markup.</param>
    void NavigateToString(string htmlContent);

    /// <summary>Maps a virtual host name to a local directory on disk.</summary>
    /// <param name="hostName">Virtual host name without scheme.</param>
    /// <param name="folderPath">Local filesystem directory to expose read-only.</param>
    void MapVirtualHost(string hostName, string folderPath);

    /// <summary>Resizes the surface backing viewport.</summary>
    /// <param name="width">Target width in pixels.</param>
    /// <param name="height">Target height in pixels.</param>
    void Resize(int width, int height);

    /// <summary>Posts a JSON payload from managed code into the web document.</summary>
    /// <param name="json">JSON string payload.</param>
    void PostMessage(string json);

    /// <summary>Forwards a local pointer move coordinate into the web surface.</summary>
    /// <param name="localPos">Pointer position in local surface pixels.</param>
    void ForwardPointerMove(Vector2 localPos);

    /// <summary>Forwards a pointer button press or release into the web surface.</summary>
    /// <param name="button">Mouse button index (0 = left, 1 = middle, 2 = right).</param>
    /// <param name="isDown">True for press; false for release.</param>
    /// <param name="localPos">Pointer position in local surface pixels.</param>
    void ForwardPointerButton(int button, bool isDown, Vector2 localPos);

    /// <summary>Forwards a mouse wheel scroll delta into the web surface.</summary>
    /// <param name="delta">Wheel delta in logical scroll units.</param>
    void ForwardMouseWheel(Vector2 delta);

    /// <summary>Forwards a Win32 keyboard message into the web surface.</summary>
    /// <param name="msg">Win32 message identifier (for example WM_KEYDOWN or WM_CHAR).</param>
    /// <param name="wParam">Message WPARAM value.</param>
    /// <param name="lParam">Message LPARAM value.</param>
    void ForwardKeyEvent(uint msg, nuint wParam, nint lParam);

    /// <summary>Gets the active capture or frame interval in milliseconds.</summary>
    int CurrentCaptureIntervalMs { get; }

    /// <summary>Gets the most recent capture or host copy duration in milliseconds.</summary>
    double LastCaptureMs { get; }

    /// <summary>Gets the exponentially smoothed capture/copy duration in milliseconds.</summary>
    double AvgCaptureMs { get; }

    /// <summary>Gets the most recent DX11 texture upload or bind duration in milliseconds.</summary>
    double LastUploadMs { get; }

    /// <summary>Gets total frames produced by the backend.</summary>
    long CapturedFrames { get; }

    /// <summary>Gets total unchanged frames skipped without staging copy.</summary>
    long SkippedUnchangedFrames { get; }

    /// <summary>Gets total frames presented on the game DX11 device.</summary>
    long UploadedFrames { get; }

    /// <summary>Gets whether a DOM editable text input currently holds focus.</summary>
    bool WantsTextInput { get; }

    /// <summary>Gets the exact DOM IME caret anchor relative to surface top-left, or null if unavailable.</summary>
    Vector2? ImeCaretLocalPos { get; }

    /// <summary>Gets the actual valid rendered pixel dimensions of the current backing frame.</summary>
    Vector2 RenderedContentSize { get; }

    /// <summary>Gets the UV upper-right coordinate corresponding to <see cref="RenderedContentSize"/>.</summary>
    Vector2 TextureUvMax { get; }

    /// <summary>
    /// Atomically reads the active texture handle, valid rendered dimensions, and matching UV upper-right.
    /// </summary>
    bool TryGetFrameSnapshot(out ImTextureID handle, out Vector2 contentSize, out Vector2 uvMax);

    /// <summary>
    /// Notifies the backend whether the surface is currently visible on screen.
    /// </summary>
    /// <param name="active">True while rendered on screen; false when hidden.</param>
    void SetCaptureActive(bool active);

    /// <summary>
    /// Commits pending pixels or shared handles into the active DX11 texture on the render thread.
    /// </summary>
    /// <param name="device">Active D3D11 device handle.</param>
    void UploadGpuTextureIfDirty(ID3D11Device* device);

    /// <summary>
    /// Updates cached pointer coordinates so wheel events hit-test under the cursor.
    /// </summary>
    /// <param name="localPos">Pointer position in logical surface pixels.</param>
    void SyncPointerPosition(Vector2 localPos);

    /// <summary>
    /// Forwards active CJK IME composition text to the web surface.
    /// </summary>
    /// <param name="text">Current composition string.</param>
    void ForwardImeComposition(string text);

    /// <summary>
    /// Commits final IME text into the focused DOM input.
    /// </summary>
    /// <param name="text">Committed text.</param>
    void ForwardImeCommit(string text);

    /// <summary>
    /// Cancels active CJK IME composition in the web surface.
    /// </summary>
    void ForwardImeCancel();

    /// <summary>
    /// Clears cached editable focus and IME caret coordinates.
    /// </summary>
    void ClearInputFocus();

    /// <summary>
    /// Opens the developer inspector window for this web surface.
    /// </summary>
    void OpenDevTools();

    /// <summary>
    /// Closes the developer inspector window for this web surface when supported.
    /// </summary>
    void CloseDevTools();
}
