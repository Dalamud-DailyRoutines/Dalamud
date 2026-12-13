using System.Numerics;

using Dalamud.Bindings.ImGui;

using TerraFX.Interop.DirectX;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Internal surface contract shared by in-game WebView renderers.
/// </summary>
internal unsafe interface IInternalInGameSurface : IWebSurface
{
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
    /// Opens the developer inspector window for this web surface.
    /// </summary>
    void OpenDevTools();

    /// <summary>
    /// Closes the developer inspector window for this web surface when supported.
    /// </summary>
    void CloseDevTools();
}
