using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Interface.Utility;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller;

/// <summary>
/// 插件安装器更新日志视图。
/// </summary>
internal partial class PluginInstallerWindow
{
    private void DrawChangelogList(
        bool displayDalamud,
        bool displayPlugins)
    {
        var entries = this.backend.QueryChangelogs(displayDalamud, displayPlugins, this.searchText);

        if (entries.Count == 0)
        {
            ImGui.TextColored(
                ImGuiColors.DalamudGrey2,
                !string.IsNullOrWhiteSpace(this.searchText)
                    ? "未找到符合搜索条件的更新日志"
                    : !displayDalamud
                        ? "已安装的插件均无更新日志"
                        : "暂无更新日志");
            return;
        }

        for (var i = 0; i < entries.Count; i++)
            this.DrawChangelogEntry(entries[i]);
    }

    private void DrawChangelogEntry(ChangelogEntryDto entry)
    {
        ImGui.Separator();

        var startCursor = ImGui.GetCursorPos();
        var iconSize = ImGuiHelpers.ScaledVector2(64, 64);
        var cursorBeforeImage = ImGui.GetCursorPos();
        var rectOffset = ImGui.GetWindowContentRegionMin() + ImGui.GetWindowPos();

        if (ImGui.IsRectVisible(rectOffset + cursorBeforeImage, rectOffset + cursorBeforeImage + iconSize))
        {
            IDalamudTextureWrap icon = entry.IsDalamud
                ? this.imageCache.CorePluginIcon
                : this.imageCache.DefaultIcon;

            if (!entry.IsDalamud &&
                !string.IsNullOrEmpty(entry.PluginKey) &&
                !string.IsNullOrEmpty(entry.InternalName))
            {
                var iconSource = new PluginImageSource(
                    entry.PluginKey,
                    entry.InternalName,
                    entry.IconUrl,
                    null,
                    entry.Dip17Channel,
                    entry.DevPluginDirectory);
                if (this.imageCache.TryGetIcon(in iconSource, out var cachedIconTex, out _) && cachedIconTex != null)
                    icon = cachedIconTex;
            }

            ImGui.Image(icon.Handle, iconSize);
        }
        else
        {
            ImGui.Dummy(iconSize);
        }

        ImGui.SameLine();
        ImGuiHelpers.ScaledDummy(5, 0);
        ImGui.SameLine();

        var cursor = ImGui.GetCursorPos();
        ImGui.TextUnformatted(entry.Title ?? string.Empty);

        ImGui.SameLine();
        ImGui.TextColored(ImGuiColors.DalamudGrey3, $" v{entry.Version}");

        if (!string.IsNullOrEmpty(entry.Author))
        {
            ImGui.SameLine();
            ImGui.TextColored(ImGuiColors.DalamudGrey3, $" 作者：{entry.Author}");
        }

        if (entry.DateUtc != DateTime.MinValue)
        {
            var localDate = entry.DateUtc.ToLocalTime();
            var whenText = localDate.LocRelativePastLong();
            var whenSize = ImGui.CalcTextSize(whenText);
            ImGui.SameLine(MathF.Max(cursor.X, ImGui.GetWindowWidth() - whenSize.X - (25 * ImGuiHelpers.GlobalScale)));
            ImGui.TextColored(ImGuiColors.DalamudGrey3, whenText);
            if (ImGui.IsItemHovered())
                ImGui.SetTooltip("发布于：" + localDate.LocAbsolute());
        }

        cursor.Y += ImGui.GetTextLineHeightWithSpacing();
        ImGui.SetCursorPos(cursor);

        ImGui.TextWrapped(entry.Text ?? string.Empty);

        var endCursor = ImGui.GetCursorPos();
        var sectionSize = Math.Max(66 * ImGuiHelpers.GlobalScale, endCursor.Y - startCursor.Y);
        startCursor.Y += sectionSize;
        ImGui.SetCursorPos(startCursor);
    }
}
