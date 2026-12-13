using System;
using System.Numerics;

using Dalamud.Interface.Textures.TextureWraps;

namespace Dalamud.Interface.WebView;

/// <summary>
/// Represents an embeddable browser surface backed by a managed <see cref="IDalamudTextureWrap"/>.
/// </summary>
public interface IWebSurface : IDisposable
{
    /// <summary>Gets the active rendering mode used by this surface.</summary>
    WebViewRenderMode ActiveMode { get; }

    /// <summary>Gets the current DX11 texture wrap for rendering inside ImGui, or null before initialization.</summary>
    IDalamudTextureWrap? Texture { get; }

    /// <summary>Gets the current surface pixel dimensions.</summary>
    Vector2 Size { get; }

    /// <summary>Gets a value indicating whether the underlying WebView backend is ready.</summary>
    bool IsReady { get; }

    /// <summary>Occurs when the web page sends a JSON message via window.chrome.webview.postMessage.</summary>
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
}
