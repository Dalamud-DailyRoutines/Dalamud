using System.Numerics;
using Dalamud.Interface.Windowing;

namespace Dalamud.Interface.WebView;

/// <summary>
/// Configuration options for creating a top-level <see cref="IWebWindow"/>.
/// </summary>
/// <param name="Title">Window title and ImGui ID for the created WebView window.</param>
/// <param name="InitialSize">Initial window size in logical pixels.</param>
/// <param name="SizeConstraints">Optional minimum and maximum window size limits.</param>
/// <param name="VirtualHostName">Optional virtual host name mapped to <paramref name="VirtualHostFolderPath"/>.</param>
/// <param name="VirtualHostFolderPath">Optional local folder path served at <paramref name="VirtualHostName"/>.</param>
/// <param name="BackgroundColorRgba">Packed RGBA background fill used before web content paints.</param>
public sealed record WebWindowOptions
(
    string                 Title,
    Vector2                InitialSize,
    WindowSizeConstraints? SizeConstraints       = null,
    string?                VirtualHostName       = null,
    string?                VirtualHostFolderPath = null,
    uint                   BackgroundColorRgba   = 0x00000000
)
{
    /// <summary>Gets a value indicating whether to show the host title bar; false for frameless presentation.</summary>
    public bool ShowTitleBar { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether to show the host window outer border; false for borderless frame.
    /// </summary>
    public bool ShowBorder { get; init; } = true;

    /// <summary>Gets a value indicating whether the user can resize the window.</summary>
    public bool AllowResize { get; init; } = true;

    /// <summary>
    /// Gets whether the native ImGui bottom-right resize grip is rendered; null shows it only on bordered
    /// non-transparent windows.
    /// </summary>
    public bool? ShowResizeGrip { get; init; }

    /// <summary>Gets a value indicating whether to disable open/close alpha fade animations.</summary>
    public bool DisableFadeInFadeOut { get; init; }

    /// <summary>Gets a value indicating whether ImGui persists window size and position across sessions.</summary>
    public bool RememberLayout { get; init; } = true;

    /// <summary>Gets a value indicating whether Dalamud background blur applies behind this window.</summary>
    public bool AllowBackgroundBlur { get; init; } = true;

    /// <summary>
    /// Gets an optional per-window background blur override in [0.0, 1.0]; null inherits global setting.
    /// </summary>
    public float? BackgroundBlurFactor { get; init; }

    /// <summary>
    /// Gets a value indicating whether the host ImGui window suppresses its default opaque background.
    /// </summary>
    public bool TransparentBackground { get; init; }

    /// <summary>Gets an optional override for user UI hide (Scroll Lock); null inherits plugin UiBuilder.</summary>
    public bool? HideOnUserUiHide { get; init; }

    /// <summary>Gets an optional override for cutscene hide; null inherits plugin UiBuilder.</summary>
    public bool? HideInCutscenes { get; init; }

    /// <summary>Gets an optional override for GPose hide; null inherits plugin UiBuilder.</summary>
    public bool? HideInGpose { get; init; }

    /// <summary>Gets a value indicating whether global WebView theme tokens are injected into this window.</summary>
    public bool FollowGlobalTheme { get; init; } = true;
}
