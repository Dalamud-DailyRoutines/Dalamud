using Dalamud.Interface.Windowing;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Internal bridge allowing <see cref="WindowHost"/> to open WebView DevTools from the titlebar menu.
/// </summary>
internal interface IDevToolsHostWindow
{
    void OpenDevToolsFromHost();
}
