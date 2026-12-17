using Dalamud.Game.Gui;

namespace Dalamud.Interface.Internal;

/// <summary>
/// Determines when the game's title menu can host the Dalamud menu.
/// </summary>
internal static class TitleScreenMenuVisibility
{
    internal static bool IsReady(GameGui gameGui)
    {
        var titleMenu = gameGui.GetAddonByName("_TitleMenu"u8);
        return titleMenu.IsVisible && titleMenu.IsReady &&
               gameGui.GetAddonByName("CharaSelect"u8).IsNull &&
               gameGui.GetAddonByName("CharaMake"u8).IsNull &&
               gameGui.GetAddonByName("TitleDCWorldMap"u8).IsNull &&
               !gameGui.GetAddonByName("Logo"u8).IsVisible &&
               !gameGui.GetAddonByName("TitleConnect"u8).IsVisible &&
               !gameGui.GetAddonByName("NowLoading"u8).IsVisible;
    }
}
