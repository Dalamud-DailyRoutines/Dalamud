using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller;

/// <summary>
/// 插件安装器更新日志视图。
/// </summary>
internal partial class PluginInstallerWindow
{
    private void DrawChangelogList(bool displayDalamud, bool displayPlugins)
    {
        var entries = this.backend.Changelogs.QueryChangelogs(displayDalamud, displayPlugins, this.searchText);

        if (entries.Count == 0)
        {
            var isSearching = !string.IsNullOrWhiteSpace(this.searchText);
            InstallerWidgets.EmptyState
            (
                isSearching ?
                    FontAwesomeIcon.Search :
                    FontAwesomeIcon.History,
                isSearching ?
                    "没有匹配的更新日志" :
                    "暂无更新日志",
                isSearching ?
                    "请更换关键词后重试。" :
                    "已安装插件的更新内容会显示在这里。"
            );
            return;
        }

        for (var i = 0; i < entries.Count; i++)
        {
            using var id = ImRaii.PushId(i);
            this.DrawChangelogEntry(entries[i], i > 0);
        }
    }

    private void DrawChangelogEntry(ChangelogEntry entry, bool drawDivider)
    {
        var scale    = InstallerTheme.Scale;
        var width    = ImGui.GetContentRegionAvail().X - (6f * scale);
        var drawList = ImGui.GetWindowDrawList();
        var start    = ImGui.GetCursorScreenPos();
        if (drawDivider)
            drawList.AddRectFilled(start, start + new Vector2(width, 1f), InstallerTheme.U32(InstallerTheme.Divider));

        start.Y += InstallerTheme.ByDensity(14f, 8f) * scale;
        var iconSize = InstallerTheme.ByDensity(38f, 32f) * scale;
        var textLeft = iconSize + (14f * scale);
        var iconMax  = start    + new Vector2(iconSize);

        if (ImGui.IsRectVisible(start, iconMax))
        {
            drawList.AddImageRounded
            (
                this.GetChangelogIcon(entry).Handle,
                start,
                iconMax,
                Vector2.Zero,
                Vector2.One,
                InstallerTheme.U32(Vector4.One),
                MathF.Min(InstallerTheme.Rounding * 1.5f, iconSize * 0.25f)
            );
        }

        var dateWidth = 0f;

        if (entry.DateUTC != DateTime.MinValue)
        {
            var localDate = entry.DateUTC.ToLocalTime();
            var dateText  = localDate.LocRelativePastLong();
            dateWidth = ImGui.CalcTextSize(dateText).X;
            ImGui.SetCursorScreenPos(start + new Vector2(width - dateWidth, 0f));
            ImGui.TextColored(InstallerTheme.TextMuted, dateText);
            if (ImGui.IsItemHovered())
                ImGui.SetTooltip(localDate.LocAbsolute());
            dateWidth += 12f * scale;
        }

        var title = InstallerText.Fit(entry.Title, (width - textLeft - dateWidth) * 0.6f);
        var x     = start.X + textLeft;
        drawList.AddText
        (
            start with
            {
                X = x
            },
            InstallerTheme.U32(InstallerTheme.Text),
            title.Text ?? string.Empty
        );
        x += title.Width + (8f * scale);
        var version = InstallerText.Fit(entry.Version, start.X + width - dateWidth - x);
        drawList.AddText
        (
            start with
            {
                X = x
            },
            InstallerTheme.U32(InstallerTheme.AccentText),
            version.Text ?? string.Empty
        );
        x += version.Width + (10f * scale);
        var author = InstallerText.Fit(entry.Author, start.X + width - dateWidth - x);
        if (author.Text != null)
            drawList.AddText
            (
                start with
                {
                    X = x
                },
                InstallerTheme.U32(InstallerTheme.TextMuted),
                author.Text
            );

        ImGui.SetCursorScreenPos(start                      + new Vector2(textLeft, ImGui.GetTextLineHeight() + (6f * scale)));
        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width - textLeft);
        ImGui.TextColored(InstallerTheme.TextSecondary, entry.Text?.Trim() ?? string.Empty);
        ImGui.PopTextWrapPos();

        var bottom = MathF.Max(ImGui.GetItemRectMax().Y, iconMax.Y) + (InstallerTheme.ByDensity(14f, 8f) * scale);
        ImGui.SetCursorScreenPos
        (
            start with
            {
                Y = bottom
            }
        );
        ImGui.Dummy(Vector2.Zero);
    }

    private IDalamudTextureWrap GetChangelogIcon(ChangelogEntry entry)
    {
        if (entry.IsDalamud)
            return this.imageCache.CorePluginIcon;

        if (string.IsNullOrEmpty(entry.PluginKey) || string.IsNullOrEmpty(entry.InternalName))
            return this.imageCache.DefaultIcon;

        var source = new PluginImageSource
        (
            entry.PluginKey,
            entry.InternalName,
            entry.IconURL,
            null,
            entry.Dip17Channel,
            entry.DevPluginDirectory
        );
        return this.imageCache.TryGetIcon(in source, out var icon, out _) && icon != null ?
                   icon :
                   this.imageCache.DefaultIcon;
    }
}
