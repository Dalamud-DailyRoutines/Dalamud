using System.Numerics;
using FFXIVClientStructs.FFXIV.Component.GUI;

namespace Dalamud.Game.Tooltip.StyleOptions;

internal static unsafe class TooltipThemeColor
{
    public static Vector4 GetColor(uint colorID, Vector4 fallback)
    {
        var stage = AtkStage.Instance();
        if (stage is null || stage->AtkUIColorHolder is null)
            return fallback;

        var color = stage->AtkUIColorHolder->GetColor(true, colorID);
        var a     = (byte)(color >> 24);
        var b     = (byte)(color >> 16);
        var g     = (byte)(color >> 8);
        var r     = (byte)color;

        return new Vector4(r / 255.0f, g / 255.0f, b / 255.0f, a / 255.0f);
    }
}
