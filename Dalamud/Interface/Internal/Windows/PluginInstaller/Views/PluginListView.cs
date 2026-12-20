using System.Collections.Generic;
using System.Drawing;
using System.Numerics;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Components;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件列表虚拟化视图（固定行高 + ImGuiListClipper + Soil 分组侧边条 + 行内进度与快捷操作）。
/// </summary>
internal sealed class PluginListView
{
    private const float BaseRowHeight = 68f;
    private const float BaseIconSize = 52f;
    private const float BaseRepoBarWidth = 4f;
    private const float BaseRepoBarPad = 6f;

    private readonly PluginInstallerBackend backend;
    private readonly PluginImageCache imageCache;
    private readonly DalamudConfiguration configuration;
    private readonly InstallerModalsView modalsView;
    private readonly HashSet<string> collapsedRepoGroups = new(StringComparer.Ordinal);

    private DisplayEntry[] displayEntries = [];
    private IReadOnlyList<PluginRowDto>? lastRowsRef;
    private IReadOnlyList<RepoGroupDto>? lastRepoGroupsRef;
    private int lastRowsCount = -1;
    private bool lastGroupByRepo;
    private int collapsedVersion;
    private int lastCollapsedVersion = -1;

    private float savedScrollY;
    private bool restoreScrollPending;
    private string? activeRepoMenuUrl;
    private bool openRepoMenuNextFrame;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginListView"/> class.
    /// </summary>
    /// <param name="backend">安装器后端协调器。</param>
    /// <param name="imageCache">插件图标与截图缓存。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="modalsView">弹窗视图。</param>
    public PluginListView(
        PluginInstallerBackend backend,
        PluginImageCache imageCache,
        DalamudConfiguration configuration,
        InstallerModalsView modalsView)
    {
        this.backend = backend;
        this.imageCache = imageCache;
        this.configuration = configuration;
        this.modalsView = modalsView;
    }

    private readonly struct DisplayEntry
    {
        public readonly bool IsGroupHeader;
        public readonly int RepoGroupIndex;
        public readonly int RowIndex;

        public DisplayEntry(bool isGroupHeader, int repoGroupIndex, int rowIndex)
        {
            this.IsGroupHeader = isGroupHeader;
            this.RepoGroupIndex = repoGroupIndex;
            this.RowIndex = rowIndex;
        }
    }

    /// <summary>
    /// 请求在下次绘制列表时恢复此前记录的垂直滚动位置。
    /// </summary>
    public void RequestRestoreScroll() => this.restoreScrollPending = true;

    /// <summary>
    /// 重置列表滚动位置到顶部。
    /// </summary>
    public void ResetScroll()
    {
        this.savedScrollY = 0f;
        this.restoreScrollPending = true;
    }

    /// <summary>
    /// 绘制插件列表。
    /// </summary>
    /// <param name="result">列表查询快照。</param>
    /// <param name="groupKind">当前分组类型。</param>
    /// <param name="categoryKind">当前分类类型。</param>
    /// <param name="searchText">当前搜索文本。</param>
    /// <param name="showInstalledTag">是否在行内显示“已安装”徽标（用于“所有插件”视图）。</param>
    /// <param name="hasActiveFilters">是否存在激活的筛选条件。</param>
    /// <param name="groupByRepo">是否启用 Soil 按仓库分组显示。</param>
    /// <param name="selectedPluginKey">当前选中的插件键。</param>
    /// <param name="operationsByPluginKey">按 PluginKey 索引的当前操作快照字典。</param>
    /// <param name="busyLockKeys">当前处于活跃操作状态的 LockKey 集合。</param>
    /// <param name="clickedPluginKey">本帧被点击选中的插件键。</param>
    /// <returns>若本帧有插件行被点击选中则为 <see langword="true"/>。</returns>
    public bool Draw(
        PluginListResult result,
        PluginCategoryManager.GroupKind groupKind,
        PluginCategoryManager.CategoryKind categoryKind,
        string searchText,
        bool showInstalledTag,
        bool hasActiveFilters,
        bool groupByRepo,
        string? selectedPluginKey,
        IReadOnlyDictionary<string, PluginOperationSnapshot> operationsByPluginKey,
        IReadOnlySet<string> busyLockKeys,
        out string? clickedPluginKey)
    {
        clickedPluginKey = null;

        var rows = result.Rows;
        var repoGroups = result.RepoGroups;
        var useSoilGrouping = groupByRepo && repoGroups is { Count: > 0 };

        if (rows.Count == 0)
        {
            this.savedScrollY = 0f;
            DrawEmptyState(groupKind, categoryKind, searchText, hasActiveFilters);
            return false;
        }

        this.EnsureDisplayEntries(rows, repoGroups, useSoilGrouping);

        var scale = ImGuiHelpers.GlobalScale;
        var rowHeight = BaseRowHeight * scale;
        var style = ImGui.GetStyle();

        // 恢复滚动位置（需要在 clipper 提交总高度后再应用，否则会被上一帧 ScrollMaxY 截断）
        var shouldRestoreScroll = this.restoreScrollPending;
        if (shouldRestoreScroll)
            this.restoreScrollPending = false;

        var rowClickOccurred = false;
        var drawList = ImGui.GetWindowDrawList();
        var repoStatusMap = BuildRepoStatusLookup(result.Repos, useSoilGrouping);

        using (ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, new Vector2(style.ItemSpacing.X, 0f)))
        {
            var clipper = ImGui.ImGuiListClipper();
            clipper.Begin(this.displayEntries.Length, rowHeight);

            while (clipper.Step())
            {
                for (var displayIdx = clipper.DisplayStart; displayIdx < clipper.DisplayEnd; displayIdx++)
                {
                    if ((uint)displayIdx >= (uint)this.displayEntries.Length)
                        break;

                    var entry = this.displayEntries[displayIdx];
                    if (entry.IsGroupHeader)
                    {
                        var group = repoGroups![entry.RepoGroupIndex];
                        repoStatusMap.TryGetValue(group.RepoUrl, out var statusDto);
                        this.DrawRepoGroupHeaderRow(group, statusDto, repoGroups, rowHeight, scale, drawList);
                    }
                    else
                    {
                        var row = rows[entry.RowIndex];
                        var repoUrlForBar = useSoilGrouping && entry.RepoGroupIndex >= 0
                            ? repoGroups![entry.RepoGroupIndex].RepoUrl
                            : null;
                        operationsByPluginKey.TryGetValue(row.PluginKey, out var op);
                        var isBusy = busyLockKeys.Contains(row.LockKey);

                        if (this.DrawPluginRow(
                            row,
                            op,
                            isBusy,
                            repoUrlForBar,
                            row.PluginKey == selectedPluginKey,
                            showInstalledTag,
                            rowHeight,
                            scale,
                            drawList))
                        {
                            clickedPluginKey = row.PluginKey;
                            rowClickOccurred = true;
                        }
                    }
                }
            }

            clipper.End();
            clipper.Destroy();
        }

        if (shouldRestoreScroll)
            ImGui.SetScrollY(this.savedScrollY);

        if (!string.IsNullOrWhiteSpace(searchText))
        {
            ImGuiHelpers.ScaledDummy(12);
            using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
                ImGuiHelpers.CenteredText($"没有更多与“{searchText}”相关的搜索结果");
            ImGuiHelpers.ScaledDummy(12);
        }

        // 记录当前滚动位置（供窄窗返回时恢复）
        this.savedScrollY = ImGui.GetScrollY();

        // 仓库侧边条右键菜单（统一在列表末尾弹出，避免 clipper 跳过导致菜单消失）
        this.DrawRepoContextMenuPopup(repoGroups, result.Repos, result.SafeMode);

        return rowClickOccurred;
    }

    private static Dictionary<string, RepoStatusDto> BuildRepoStatusLookup(
        IReadOnlyList<RepoStatusDto> repos,
        bool needed)
    {
        var map = new Dictionary<string, RepoStatusDto>(needed ? repos.Count : 0, StringComparer.OrdinalIgnoreCase);
        if (!needed)
            return map;

        for (var i = 0; i < repos.Count; i++)
            map.TryAdd(repos[i].RepoUrl, repos[i]);

        return map;
    }

    private static Vector3 GetRepoColorRgb(string repoUrl)
    {
        var hash = (uint)repoUrl.GetHashCode();
        var hue = (hash % 360) / 360f;
        float r = 0f, g = 0f, b = 0f;
        ImGui.ColorConvertHSVtoRGB(hue, 0.6f, 0.8f, ref r, ref g, ref b);
        return new Vector3(r, g, b);
    }

    private static void DrawCautionTape(
        ImDrawListPtr drawList,
        Vector2 min,
        Vector2 size,
        float stripeWidth,
        float skewAmount)
    {
        var yellow = ImGui.ColorConvertFloat4ToU32(new Vector4(1.0f, 0.9f, 0.0f, 0.08f));
        var numStripes = (int)(size.X / stripeWidth) + (int)(size.Y / skewAmount) + 1;

        drawList.PushClipRect(min, min + size, true);
        for (var i = 0; i < numStripes; i += 2)
        {
            var x0 = min.X + (i * stripeWidth);
            var x1 = x0 + stripeWidth;
            var y0 = min.Y;
            var y1 = y0 + size.Y;

            drawList.AddQuadFilled(
                new Vector2(x0, y0),
                new Vector2(x1, y0),
                new Vector2(x1 - skewAmount, y1),
                new Vector2(x0 - skewAmount, y1),
                yellow);
        }

        drawList.PopClipRect();
    }

    private static void DrawEmptyState(
        PluginCategoryManager.GroupKind groupKind,
        PluginCategoryManager.CategoryKind categoryKind,
        string searchText,
        bool hasActiveFilters)
    {
        string text;
        if (groupKind == PluginCategoryManager.GroupKind.Installed)
        {
            text = categoryKind switch
            {
                PluginCategoryManager.CategoryKind.All => "尚未安装任何插件\n可从“所有插件”标签页安装",
                PluginCategoryManager.CategoryKind.IsTesting => "当前没有正在测试的插件\n可在插件右键菜单中选择接收测试版",
                PluginCategoryManager.CategoryKind.UpdateablePlugins => "当前没有可更新的插件",
                PluginCategoryManager.CategoryKind.EnabledPlugins => "没有已启用的插件",
                PluginCategoryManager.CategoryKind.DisabledPlugins => "没有已禁用的插件",
                PluginCategoryManager.CategoryKind.IncompatiblePlugins => "没有不兼容的插件",
                PluginCategoryManager.CategoryKind.FavoritePlugins => "尚未收藏任何插件。\n可通过右键菜单收藏。",
                _ => "未找到符合条件的插件",
            };
        }
        else if (groupKind == PluginCategoryManager.GroupKind.DevTools &&
                 categoryKind == PluginCategoryManager.CategoryKind.DevInstalled)
        {
            text = "没有开发版插件，可在设置中添加";
        }
        else if (!string.IsNullOrWhiteSpace(searchText) || hasActiveFilters)
        {
            text = "未找到符合搜索条件的插件";
        }
        else
        {
            text = "当前没有可用的插件";
        }

        ImGuiHelpers.ScaledDummy(60);
        using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
        {
            foreach (var line in text.Split('\n'))
                ImGuiHelpers.CenteredText(line);
        }
    }

    private static void CopyRepoUrl(string repoUrl)
    {
        ImGui.SetClipboardText(repoUrl);
        Service<NotificationManager>.Get().AddNotification("复制了仓库链接到剪贴板。", "已复制", NotificationType.Success);
    }

    private void EnsureDisplayEntries(
        IReadOnlyList<PluginRowDto> rows,
        IReadOnlyList<RepoGroupDto>? repoGroups,
        bool useSoilGrouping)
    {
        if (ReferenceEquals(this.lastRowsRef, rows) &&
            ReferenceEquals(this.lastRepoGroupsRef, repoGroups) &&
            this.lastRowsCount == rows.Count &&
            this.lastGroupByRepo == useSoilGrouping &&
            this.lastCollapsedVersion == this.collapsedVersion)
        {
            return;
        }

        this.lastRowsRef = rows;
        this.lastRepoGroupsRef = repoGroups;
        this.lastRowsCount = rows.Count;
        this.lastGroupByRepo = useSoilGrouping;
        this.lastCollapsedVersion = this.collapsedVersion;

        if (!useSoilGrouping || repoGroups == null)
        {
            var flat = new DisplayEntry[rows.Count];
            for (var i = 0; i < rows.Count; i++)
                flat[i] = new DisplayEntry(false, -1, i);

            this.displayEntries = flat;
            return;
        }

        var capacity = repoGroups.Count;
        for (var g = 0; g < repoGroups.Count; g++)
        {
            if (!this.collapsedRepoGroups.Contains(repoGroups[g].RepoUrl))
                capacity += repoGroups[g].Count;
        }

        var list = new List<DisplayEntry>(capacity);
        for (var g = 0; g < repoGroups.Count; g++)
        {
            var group = repoGroups[g];
            list.Add(new DisplayEntry(true, g, -1));

            if (this.collapsedRepoGroups.Contains(group.RepoUrl))
                continue;

            var end = Math.Min(rows.Count, group.StartIndex + group.Count);
            for (var r = Math.Max(0, group.StartIndex); r < end; r++)
                list.Add(new DisplayEntry(false, g, r));
        }

        this.displayEntries = [.. list];
    }

    private void DrawRepoGroupHeaderRow(
        RepoGroupDto group,
        RepoStatusDto? statusDto,
        IReadOnlyList<RepoGroupDto> allGroups,
        float rowHeight,
        float scale,
        ImDrawListPtr drawList)
    {
        using var id = ImRaii.PushId($"repo_hdr|{group.RepoUrl}");

        var availWidth = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var rowMin = ImGui.GetCursorScreenPos();
        var rowMax = rowMin + new Vector2(availWidth, rowHeight);

        var rgb = GetRepoColorRgb(group.RepoUrl);
        var barColorU32 = ImGui.ColorConvertFloat4ToU32(new Vector4(rgb.X, rgb.Y, rgb.Z, 1f));
        var isCollapsed = this.collapsedRepoGroups.Contains(group.RepoUrl);

        // 卡片上下留白，使其在固定行高内呈现紧凑清晰的分组头外观
        var vMargin = 10f * scale;
        var cardMin = new Vector2(rowMin.X, rowMin.Y + vMargin);
        var cardMax = new Vector2(rowMax.X - (2f * scale), rowMax.Y - vMargin);
        var cardHeight = MathF.Max(20f * scale, cardMax.Y - cardMin.Y);

        var bgAlpha = isCollapsed ? 0.30f : 0.16f;
        var bgCol = ImGui.ColorConvertFloat4ToU32(new Vector4(rgb.X * 0.45f, rgb.Y * 0.45f, rgb.Z * 0.45f, bgAlpha));
        drawList.AddRectFilled(cardMin, cardMax, bgCol, 4f * scale);
        drawList.AddRect(cardMin, cardMax, ImGui.ColorConvertFloat4ToU32(new Vector4(rgb.X, rgb.Y, rgb.Z, isCollapsed ? 0.9f : 0.45f)), 4f * scale);

        // 左侧色条
        var barW = BaseRepoBarWidth * scale;
        drawList.AddRectFilled(cardMin, new Vector2(cardMin.X + barW, cardMax.Y), barColorU32, 2f * scale);

        // 右侧复制按钮宽度
        var copyBtnWidth = ImGui.GetFrameHeight() + (6f * scale);
        var mainClickWidth = MathF.Max(20f, availWidth - copyBtnWidth - (8f * scale));

        // 右侧复制链接图标按钮
        var copyBtnPos = new Vector2(cardMax.X - copyBtnWidth + (2f * scale), cardMin.Y + ((cardHeight - ImGui.GetFrameHeight()) * 0.5f));
        ImGui.SetCursorScreenPos(copyBtnPos);
        if (ImGuiComponents.IconButton("##copy_repo", FontAwesomeIcon.Copy))
            CopyRepoUrl(group.RepoUrl);
        if (ImGui.IsItemHovered())
            ImGui.SetTooltip("复制仓库链接");

        // 左侧主体点击切换折叠/展开，右键打开仓库菜单
        ImGui.SetCursorScreenPos(cardMin);
        if (ImGui.InvisibleButton("##hdr_toggle", new Vector2(mainClickWidth, cardHeight)))
        {
            if (!this.collapsedRepoGroups.Remove(group.RepoUrl))
                this.collapsedRepoGroups.Add(group.RepoUrl);
            this.collapsedVersion++;
        }

        if (ImGui.IsItemClicked(ImGuiMouseButton.Right))
        {
            this.activeRepoMenuUrl = group.RepoUrl;
            this.openRepoMenuNextFrame = true;
        }

        if (ImGui.IsItemHovered())
        {
            var pinText = statusDto?.PinMode switch
            {
                RepoPinMode.Top => "（已置顶）",
                RepoPinMode.Bottom => "（已置底）",
                _ => string.Empty,
            };
            ImGui.SetTooltip($"{group.RepoUrl} {pinText}\n点击{(isCollapsed ? "展开" : "折叠")}分组 · 右键打开操作菜单");
        }

        // 绘制图标、标题与数量徽标
        var textClipMax = new Vector2(copyBtnPos.X - (6f * scale), cardMax.Y);
        drawList.PushClipRect(cardMin + new Vector2(barW + (6f * scale), 0f), textClipMax, true);

        var textCenterY = cardMin.Y + ((cardHeight - ImGui.GetTextLineHeight()) * 0.5f);
        var x = cardMin.X + barW + (8f * scale);

        using (ImRaii.PushFont(InterfaceManager.IconFont))
        {
            var chevron = (isCollapsed ? FontAwesomeIcon.ChevronRight : FontAwesomeIcon.ChevronDown).ToIconString();
            drawList.AddText(new Vector2(x, textCenterY), barColorU32, chevron);
            x += ImGui.CalcTextSize(chevron).X + (6f * scale);
        }

        if (statusDto?.PinMode == RepoPinMode.Top)
        {
            using (ImRaii.PushFont(InterfaceManager.IconFont))
            {
                var pinIcon = FontAwesomeIcon.Thumbtack.ToIconString();
                drawList.AddText(new Vector2(x, textCenterY), ImGui.GetColorU32(ImGuiColors.DalamudYellow), pinIcon);
                x += ImGui.CalcTextSize(pinIcon).X + (5f * scale);
            }
        }
        else if (statusDto?.PinMode == RepoPinMode.Bottom)
        {
            using (ImRaii.PushFont(InterfaceManager.IconFont))
            {
                var arrowIcon = FontAwesomeIcon.ArrowDown.ToIconString();
                drawList.AddText(new Vector2(x, textCenterY), ImGui.GetColorU32(ImGuiColors.DalamudGrey), arrowIcon);
                x += ImGui.CalcTextSize(arrowIcon).X + (5f * scale);
            }
        }

        var badgeText = group.UpdatableCount > 0
            ? $"{group.Count} 项 · {group.UpdatableCount} 可更新"
            : $"{group.Count} 项";
        var badgeSize = ImGui.CalcTextSize(badgeText);
        var badgePos = new Vector2(textClipMax.X - badgeSize.X - (4f * scale), textCenterY);

        var urlClipMax = new Vector2(MathF.Max(x + 20f, badgePos.X - (10f * scale)), cardMax.Y);
        drawList.PushClipRect(new Vector2(x, cardMin.Y), urlClipMax, true);
        drawList.AddText(new Vector2(x, textCenterY), barColorU32, group.RepoUrl);
        drawList.PopClipRect();

        if (badgePos.X > x + (30f * scale))
        {
            var badgeColor = group.UpdatableCount > 0 ? ImGuiColors.TankBlue : ImGuiColors.DalamudGrey2;
            drawList.AddText(badgePos, ImGui.GetColorU32(badgeColor), badgeText);
        }

        drawList.PopClipRect();

        // 推进光标到下一固定行位置
        ImGui.SetCursorScreenPos(new Vector2(rowMin.X, rowMax.Y));
        ImGui.Dummy(new Vector2(availWidth, 0f));

        // 未使用参数的静态分析抑制：保留参数便于未来扩展
        _ = allGroups;
    }

    private bool DrawPluginRow(
        PluginRowDto row,
        PluginOperationSnapshot? operation,
        bool isBusy,
        string? repoUrlForBar,
        bool isSelected,
        bool showInstalledTag,
        float rowHeight,
        float scale,
        ImDrawListPtr drawList)
    {
        using var id = ImRaii.PushId(row.PluginKey);

        var availWidth = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var rowMin = ImGui.GetCursorScreenPos();
        var rowMax = rowMin + new Vector2(availWidth, rowHeight);

        var contentStartX = rowMin.X;
        var hasRepoBar = !string.IsNullOrEmpty(repoUrlForBar);
        var barWidth = BaseRepoBarWidth * scale;
        var barPad = BaseRepoBarPad * scale;

        if (hasRepoBar)
            contentStartX += barWidth + barPad;

        // 悬停与选中高亮背景
        var mousePos = ImGui.GetMousePos();
        var isRowHovered = ImGui.IsWindowHovered(ImGuiHoveredFlags.AllowWhenBlockedByPopup) &&
                           mousePos.X >= rowMin.X && mousePos.X <= rowMax.X &&
                           mousePos.Y >= rowMin.Y && mousePos.Y <= rowMax.Y;

        if (isSelected)
        {
            var selCol = ImGui.GetColorU32(ImGuiCol.HeaderActive) & 0x00FFFFFFu | 0x55000000u;
            drawList.AddRectFilled(new Vector2(contentStartX, rowMin.Y), rowMax, selCol);
        }
        else if (isRowHovered)
        {
            var hovCol = ImGui.ColorConvertFloat4ToU32(new Vector4(0.5f, 0.5f, 0.5f, 0.14f));
            drawList.AddRectFilled(new Vector2(contentStartX, rowMin.Y), rowMax, hovCol);
        }

        // 测试版斜纹警示背景
        if (row.IsTesting)
        {
            DrawCautionTape(
                drawList,
                new Vector2(contentStartX, rowMin.Y + 1f),
                new Vector2(rowMax.X - contentStartX, rowHeight - 2f),
                scale * 40f,
                20f * scale);
        }

        // 底部 1px 分割线
        var sepCol = ImGui.ColorConvertFloat4ToU32(ImGuiColors.DalamudGrey.WithAlpha(0.20f));
        drawList.AddLine(
            new Vector2(contentStartX, rowMax.Y - 1f),
            new Vector2(rowMax.X, rowMax.Y - 1f),
            sepCol);

        // Soil 仓库彩色竖条（左侧连续绘制，可点击复制链接，右键打开操作菜单）
        if (hasRepoBar)
        {
            var rgb = GetRepoColorRgb(repoUrlForBar!);
            var barColorU32 = ImGui.ColorConvertFloat4ToU32(new Vector4(rgb.X, rgb.Y, rgb.Z, 1f));
            drawList.AddRectFilled(rowMin, new Vector2(rowMin.X + barWidth, rowMax.Y), barColorU32);

            ImGui.SetCursorScreenPos(rowMin);
            if (ImGui.InvisibleButton("##repo_bar_hit", new Vector2(barWidth + barPad, rowHeight)))
                CopyRepoUrl(repoUrlForBar!);

            if (ImGui.IsItemClicked(ImGuiMouseButton.Right))
            {
                this.activeRepoMenuUrl = repoUrlForBar;
                this.openRepoMenuNextFrame = true;
            }

            if (ImGui.IsItemHovered())
                ImGui.SetTooltip($"{repoUrlForBar}\n左键复制链接 · 右键打开仓库操作菜单");
        }

        // 计算右侧操作区宽度（确保与中间文字不重叠）
        var rightPad = 8f * scale;
        var rightAreaWidth = this.ComputeRightAreaWidth(row, operation, availWidth - (contentStartX - rowMin.X), scale);
        var rightStartX = MathF.Max(contentStartX + (140f * scale), rowMax.X - rightPad - rightAreaWidth);

        // 先绘制左侧/中间点击选择区（无重叠，右键弹菜单）
        var selectableWidth = MathF.Max(40f * scale, rightStartX - contentStartX - (6f * scale));
        ImGui.SetCursorScreenPos(new Vector2(contentStartX, rowMin.Y));
        var selectedClicked = ImGui.InvisibleButton("##row_sel", new Vector2(selectableWidth, rowHeight));
        this.DrawRowContextMenu(row, isBusy);

        // 绘制左侧图标（52x52 居中）
        var iconSizePx = BaseIconSize * scale;
        var iconSize = new Vector2(iconSizePx, iconSizePx);
        var iconPos = new Vector2(contentStartX + (6f * scale), rowMin.Y + ((rowHeight - iconSizePx) * 0.5f));
        this.DrawRowIcon(row, iconPos, iconSize, drawList);

        // 绘制中间名称、紧凑状态徽标与摘要
        var midLeftX = iconPos.X + iconSizePx + (10f * scale);
        var midRightX = rightStartX - (8f * scale);
        if (midRightX > midLeftX + (16f * scale))
            this.DrawRowMiddleText(row, showInstalledTag, midLeftX, midRightX, rowMin.Y, rowHeight, scale, drawList);

        // 绘制右侧高频操作区（进行中进度 / 失败重试 / 开关 / 打开 / 设置 / 更新 / 安装）
        if (rowMax.X - rightPad > rightStartX + (20f * scale))
            this.DrawRowRightActions(row, operation, isBusy, rightStartX, rowMax.X - rightPad, rowMin.Y, rowHeight, scale);

        // 推进光标到下一固定行位置
        ImGui.SetCursorScreenPos(new Vector2(rowMin.X, rowMax.Y));
        ImGui.Dummy(new Vector2(availWidth, 0f));

        return selectedClicked;
    }

    private float ComputeRightAreaWidth(
        PluginRowDto row,
        PluginOperationSnapshot? operation,
        float rowContentWidth,
        float scale)
    {
        if (operation != null && OperationBarView.IsActiveStage(operation.Stage))
            return MathF.Min(195f * scale, rowContentWidth * 0.44f);

        if (operation is { Stage: PluginOperationStage.Failed })
            return MathF.Min(205f * scale, rowContentWidth * 0.46f);

        var style = ImGui.GetStyle();
        var frameH = ImGui.GetFrameHeight();
        var iconBtnW = frameH + (style.FramePadding.X * 2f * 0.5f);

        if (row.IsInstalled)
        {
            var width = frameH * 1.55f; // ToggleButton
            if (row.IsLoaded && row.HasMainUi)
                width += style.ItemSpacing.X + iconBtnW;
            if (row.IsLoaded && row.HasConfigUi)
                width += style.ItemSpacing.X + iconBtnW;
            if (row.AvailableUpdateVersion != null && !row.IsDev)
                width += style.ItemSpacing.X + (56f * scale);

            return MathF.Min(width + (4f * scale), rowContentWidth * 0.48f);
        }

        var installText = $"安装 v{row.VersionText}";
        var fullW = ImGui.CalcTextSize(installText).X + (style.FramePadding.X * 2f) + (6f * scale);
        return MathF.Min(fullW, MathF.Min(138f * scale, rowContentWidth * 0.36f));
    }

    private void DrawRowIcon(
        PluginRowDto row,
        Vector2 iconPos,
        Vector2 iconSize,
        ImDrawListPtr drawList)
    {
        var iconMax = iconPos + iconSize;
        if (!ImGui.IsRectVisible(iconPos, iconMax))
            return;

        var iconTex = this.imageCache.DefaultIcon;
        var iconAlpha = row.IsInstalled && !row.IsWantedByProfile || (!row.IsInstalled && row.IsOutdated) ? 0.45f : 1f;
        var overlayAlpha = 1f;

        var iconSource = new PluginImageSource(
            row.IconKey ?? row.PluginKey,
            row.InternalName,
            row.IconUrl,
            null,
            row.Dip17Channel,
            row.DevPluginDirectory);
        if (this.imageCache.TryGetIcon(in iconSource, out var cachedIcon, out var loadedSince) && cachedIcon != null)
            iconTex = cachedIcon;

        if (loadedSince.HasValue)
        {
            const float fadeTime = 0.3f;
            var seconds = (float)DateTime.Now.Subtract(loadedSince.Value).TotalSeconds;
            var progress = Math.Clamp(seconds / fadeTime, 0f, 1f);
            var eased = 1f - MathF.Pow(1f - progress, 3f);
            iconAlpha *= eased;
            overlayAlpha = eased;
        }

        drawList.AddImage(iconTex.Handle, iconPos, iconMax, Vector2.Zero, Vector2.One, ImGui.ColorConvertFloat4ToU32(new Vector4(1f, 1f, 1f, iconAlpha)));

        IDalamudTextureWrap? overlay = null;
        if (row.AvailableUpdateVersion != null && !row.IsDev)
            overlay = this.imageCache.UpdateIcon;
        else if (row.HasWarning && ((row.IsInstalled && row.IsWantedByProfile) || row.IsOrphaned || row.IsIncompatible))
            overlay = this.imageCache.TroubleIcon;
        else if (!row.IsInstalled && row.IsOutdated)
            overlay = this.imageCache.OutdatedInstallableIcon;
        else if (row.IsInstalled && !row.IsWantedByProfile)
            overlay = this.imageCache.DisabledIcon;
        else if (row.IsInstalled && row.IsLoaded)
            overlay = this.imageCache.InstalledIcon;

        if (overlay != null)
        {
            drawList.AddImage(
                overlay.Handle,
                iconPos,
                iconMax,
                Vector2.Zero,
                Vector2.One,
                ImGui.ColorConvertFloat4ToU32(new Vector4(1f, 1f, 1f, overlayAlpha)));
        }
    }

    private void DrawRowMiddleText(
        PluginRowDto row,
        bool showInstalledTag,
        float leftX,
        float rightX,
        float rowTopY,
        float rowHeight,
        float scale,
        ImDrawListPtr drawList)
    {
        var lineH = ImGui.GetTextLineHeight();
        var lineGap = 4f * scale;
        var totalTextH = (lineH * 2f) + lineGap;
        var line1Y = rowTopY + ((rowHeight - totalTextH) * 0.5f);
        var line2Y = line1Y + lineH + lineGap;

        var clipMin = new Vector2(leftX, rowTopY);
        var clipMax = new Vector2(rightX, rowTopY + rowHeight);
        drawList.PushClipRect(clipMin, clipMax, true);

        // 第一行：插件名称 + 紧凑图标与状态徽标
        var x = leftX;
        var name = row.DisplayName ?? string.Empty;
        drawList.AddText(new Vector2(x, line1Y), ImGui.GetColorU32(ImGuiCol.Text), name);
        x += ImGui.CalcTextSize(name).X + (6f * scale);

        if (row.IsDev)
            x = DrawSmallIconBadge(drawList, FontAwesomeIcon.Wrench, KnownColor.MediumOrchid.Vector(), x, line1Y, scale);
        if (row.IsPinned)
            x = DrawSmallIconBadge(drawList, FontAwesomeIcon.Thumbtack, ImGuiColors.DalamudRed, x, line1Y, scale);
        if (row.IsFavorite)
            x = DrawSmallIconBadge(drawList, FontAwesomeIcon.Star, KnownColor.Gold.Vector(), x, line1Y, scale);

        if (row.IsTestingExclusive)
            x = DrawTag(drawList, "仅限测试版", ImGuiColors.DalamudYellow, x, line1Y, scale, rightX);
        else if (row.IsTesting)
            x = DrawTag(drawList, "测试版", ImGuiColors.DalamudYellow, x, line1Y, scale, rightX);
        else if (row.HasTestingAvailable && this.configuration.DoPluginTest)
            x = DrawTag(drawList, "有测试版", ImGuiColors.DalamudGrey2, x, line1Y, scale, rightX);

        if (row.AvailableUpdateVersion != null && !row.IsDev)
            x = DrawTag(drawList, "可更新", ImGuiColors.TankBlue, x, line1Y, scale, rightX);
        else if (row.RecentUpdate == RecentUpdateOutcome.Succeeded)
            x = DrawTag(drawList, "已更新", ImGuiColors.SuccessForeground, x, line1Y, scale, rightX);
        else if (row.RecentUpdate == RecentUpdateOutcome.Failed)
            x = DrawTag(drawList, "更新失败", ImGuiColors.ErrorForeground, x, line1Y, scale, rightX);

        if (showInstalledTag && row.IsInstalled)
            x = DrawTag(drawList, "已安装", ImGuiColors.HealerGreen, x, line1Y, scale, rightX);

        if (row.IsNew && !row.IsInstalled)
            x = DrawTag(drawList, "新插件", ImGuiColors.TankBlue, x, line1Y, scale, rightX);

        if (row.ScheduledForDeletion)
            x = DrawTag(drawList, "计划删除", ImGuiColors.WarningForeground, x, line1Y, scale, rightX);

        if (row.IsIncompatible)
            DrawTag(drawList, "不兼容", ImGuiColors.ErrorForeground, x, line1Y, scale, rightX);

        // 第二行：警告文案优先，否则显示作者 + 首行简介
        if (!string.IsNullOrEmpty(row.WarningText))
        {
            var warningLine = PluginInstallerFormatting.ExtractFirstLine(row.WarningText, 140);
            drawList.AddText(new Vector2(leftX, line2Y), ImGui.GetColorU32(ImGuiColors.ErrorForeground), warningLine);
        }
        else
        {
            var summary = BuildSummaryLine(row);
            drawList.AddText(new Vector2(leftX, line2Y), ImGui.GetColorU32(ImGuiColors.DalamudGrey2), summary);
        }

        drawList.PopClipRect();

        // 若第二行是警告且鼠标悬停在第二行文本区域，展示完整警告内容
        if (!string.IsNullOrEmpty(row.WarningText))
        {
            var mousePos = ImGui.GetMousePos();
            if (ImGui.IsItemHovered() && mousePos.Y >= line2Y && mousePos.Y <= line2Y + lineH)
                ImGui.SetTooltip(row.WarningText);
        }
    }

    private static float DrawSmallIconBadge(
        ImDrawListPtr drawList,
        FontAwesomeIcon icon,
        Vector4 color,
        float x,
        float y,
        float scale)
    {
        using (ImRaii.PushFont(InterfaceManager.IconFont))
        {
            var text = icon.ToIconString();
            drawList.AddText(new Vector2(x, y), ImGui.GetColorU32(color), text);
            return x + ImGui.CalcTextSize(text).X + (5f * scale);
        }
    }

    private static float DrawTag(
        ImDrawListPtr drawList,
        string label,
        Vector4 color,
        float x,
        float y,
        float scale,
        float rightX)
    {
        var padX = 4f * scale;
        var textSize = ImGui.CalcTextSize(label);
        var tagW = textSize.X + (padX * 2f);
        if (x + tagW > rightX)
            return x;

        var min = new Vector2(x, y - (1f * scale));
        var max = new Vector2(x + tagW, y + textSize.Y + (1f * scale));
        var bg = ImGui.ColorConvertFloat4ToU32(color with { W = 0.16f });
        drawList.AddRectFilled(min, max, bg, 3f * scale);
        drawList.AddText(new Vector2(x + padX, y), ImGui.GetColorU32(color), label);
        return x + tagW + (4f * scale);
    }

    private static string BuildSummaryLine(PluginRowDto row)
    {
        var author = string.IsNullOrWhiteSpace(row.Author) ? "未知作者" : row.Author;
        if (!string.IsNullOrWhiteSpace(row.DevNickname))
            author = $"{author}（{row.DevNickname}）";

        if (!string.IsNullOrWhiteSpace(row.PunchlineFirstLine))
            return $"{author} · {row.PunchlineFirstLine}";

        if (!row.IsDev && row.DownloadCount > 0)
            return $"{author} · {row.DownloadCount:N0} 次下载";

        return author;
    }

    private void DrawRowRightActions(
        PluginRowDto row,
        PluginOperationSnapshot? operation,
        bool isBusy,
        float startX,
        float endX,
        float rowTopY,
        float rowHeight,
        float scale)
    {
        var availW = endX - startX;
        var frameH = ImGui.GetFrameHeight();
        var centerY = rowTopY + ((rowHeight - frameH) * 0.5f);
        var style = ImGui.GetStyle();

        // 活跃操作：行内迷你进度条 + 真实进度文案 + 取消按钮
        if (operation != null && OperationBarView.IsActiveStage(operation.Stage))
        {
            var barH = 18f * scale;
            var textH = ImGui.GetTextLineHeight();
            var topY = rowTopY + ((rowHeight - (barH + textH + (2f * scale))) * 0.5f);
            var cancelW = operation.CanCancel ? ImGui.GetFrameHeight() : 0f;
            var barW = MathF.Max(48f * scale, availW - cancelW - (cancelW > 0f ? style.ItemSpacing.X : 0f));

            ImGui.SetCursorScreenPos(new Vector2(startX, topY));
            var progressText = PluginInstallerFormatting.FormatOperationProgressText(operation.Stage, operation.Download);
            OperationBarView.DrawOperationProgressBar(operation, new Vector2(barW, barH));

            if (operation.CanCancel)
            {
                ImGui.SetCursorScreenPos(new Vector2(startX + barW + style.ItemSpacing.X, topY + ((barH - frameH) * 0.5f)));
                if (ImGuiComponents.IconButton("##cancel_op", FontAwesomeIcon.Times))
                    this.backend.CancelOperation(operation.OperationId);
                if (ImGui.IsItemHovered())
                    ImGui.SetTooltip("取消操作");
            }

            ImGui.SetCursorScreenPos(new Vector2(startX, topY + barH + (2f * scale)));
            ImGui.PushClipRect(new Vector2(startX, topY + barH), new Vector2(endX, rowTopY + rowHeight), true);
            ImGui.TextColored(ImGuiColors.DalamudGrey2, progressText);
            ImGui.PopClipRect();
            return;
        }

        // 失败操作：红色简短原因 + 重试 + 日志
        if (operation is { Stage: PluginOperationStage.Failed })
        {
            var lineH = ImGui.GetTextLineHeight();
            var topY = rowTopY + ((rowHeight - (lineH + frameH + (2f * scale))) * 0.5f);

            ImGui.SetCursorScreenPos(new Vector2(startX, topY));
            var shortErr = PluginInstallerFormatting.ExtractFirstLine(operation.ErrorMessage ?? "操作失败", 22);
            ImGui.PushClipRect(new Vector2(startX, topY), new Vector2(endX, topY + lineH + 2f), true);
            ImGui.TextColored(ImGuiColors.ErrorForeground, shortErr);
            ImGui.PopClipRect();
            if (!string.IsNullOrEmpty(operation.ErrorMessage) && ImGui.IsItemHovered())
                ImGui.SetTooltip(operation.ErrorMessage);

            ImGui.SetCursorScreenPos(new Vector2(startX, topY + lineH + (2f * scale)));
            if (operation.CanRetry)
            {
                if (ImGui.SmallButton("重试"))
                    this.backend.RetryOperation(operation.OperationId);
                ImGui.SameLine();
            }

            if (ImGui.SmallButton("日志"))
                Service<DalamudInterface>.Get().OpenLogWindow();
            return;
        }

        // 常规空闲控制
        if (row.IsInstalled)
        {
            var cursorX = endX;

            // 开关始终靠右放置
            var toggleW = frameH * 1.55f;
            cursorX -= toggleW;
            ImGui.SetCursorScreenPos(new Vector2(cursorX, centerY));

            var isEnabled = row.IsToggleChecked;
            if (!row.CanToggle || isBusy)
            {
                ImGuiComponents.DisabledToggleButton("##row_toggle", isEnabled);
                if (ImGui.IsItemHovered())
                {
                    var reason = isBusy
                        ? "操作进行中，请稍候"
                        : !string.IsNullOrEmpty(row.ProfileDisabledReason)
                            ? row.ProfileDisabledReason
                            : !string.IsNullOrEmpty(row.WarningText)
                                ? row.WarningText
                                : "当前无法切换此插件状态";
                    ImGui.SetTooltip(reason);
                }
            }
            else if (ImGuiComponents.ToggleButton("##row_toggle", ref isEnabled))
            {
                if (isEnabled && row.CanUpdate && !row.IsDev)
                {
                    this.modalsView.ShowUpdateBeforeEnableModal(row.PluginKey, row.DisplayName);
                }
                else
                {
                    var cmd = this.backend.SubmitSetEnabled(row.PluginKey, isEnabled);
                    if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                        this.modalsView.ShowError(cmd.ErrorMessage);
                }
            }

            var btnW = frameH + (style.FramePadding.X * 2f * 0.5f);

            // 设置按钮
            if (row.IsLoaded && row.HasConfigUi)
            {
                cursorX -= style.ItemSpacing.X + btnW;
                if (cursorX >= startX)
                {
                    ImGui.SetCursorScreenPos(new Vector2(cursorX, centerY));
                    if (ImGuiComponents.IconButton("##row_cfg", FontAwesomeIcon.Cog))
                        this.backend.OpenPluginConfigUi(row.PluginKey);
                    if (ImGui.IsItemHovered())
                        ImGui.SetTooltip("打开设置");
                }
            }

            // 打开主界面按钮
            if (row.IsLoaded && row.HasMainUi)
            {
                cursorX -= style.ItemSpacing.X + btnW;
                if (cursorX >= startX)
                {
                    ImGui.SetCursorScreenPos(new Vector2(cursorX, centerY));
                    if (ImGuiComponents.IconButton("##row_open", FontAwesomeIcon.ArrowUpRightFromSquare))
                        this.backend.OpenPluginMainUi(row.PluginKey);
                    if (ImGui.IsItemHovered())
                        ImGui.SetTooltip("打开主界面");
                }
            }

            // 更新按钮
            if (row.AvailableUpdateVersion != null && !row.IsDev)
            {
                const string updateLabel = "更新";
                var updW = ImGui.CalcTextSize(updateLabel).X + (style.FramePadding.X * 2f);
                cursorX -= style.ItemSpacing.X + updW;
                if (cursorX >= startX)
                {
                    ImGui.SetCursorScreenPos(new Vector2(cursorX, centerY));
                    using (ImRaii.PushColor(ImGuiCol.Button, ImGuiColors.TankBlue.WithAlpha(0.55f)))
                    using (ImRaii.Disabled(!row.CanUpdate || isBusy))
                    {
                        if (ImGui.Button(updateLabel))
                        {
                            var cmd = this.backend.SubmitUpdate(row.PluginKey);
                            if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                                this.modalsView.ShowError(cmd.ErrorMessage);
                        }
                    }

                    if (ImGui.IsItemHovered(ImGuiHoveredFlags.AllowWhenDisabled) && !string.IsNullOrEmpty(row.AvailableUpdateVersion))
                        ImGui.SetTooltip(isBusy ? "操作进行中，请稍候" : $"更新至 v{row.AvailableUpdateVersion}");
                }
            }

            return;
        }

        // 未安装插件：[安装] 按钮
        var installLabel = $"安装 v{row.VersionText}";
        var installW = ImGui.CalcTextSize(installLabel).X + (style.FramePadding.X * 2f);
        if (installW > availW)
        {
            installLabel = "安装";
            installW = ImGui.CalcTextSize(installLabel).X + (style.FramePadding.X * 2f);
        }

        var btnX = MathF.Max(startX, endX - installW);
        ImGui.SetCursorScreenPos(new Vector2(btnX, centerY));
        using (ImRaii.Disabled(!row.CanInstall || isBusy))
        using (ImRaii.PushColor(ImGuiCol.Button, ImGuiColors.DalamudRed.Darken(0.3f).Fade(0.45f)))
        {
            if (ImGui.Button(installLabel, new Vector2(installW, frameH)))
            {
                var cmd = this.backend.SubmitInstall(row.RepoUrl, row.InternalName, row.IsTesting);
                if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                    this.modalsView.ShowError(cmd.ErrorMessage);
            }
        }

        if (ImGui.IsItemHovered(ImGuiHoveredFlags.AllowWhenDisabled))
        {
            ImGui.SetTooltip(isBusy
                ? "操作进行中，请稍候"
                : !row.CanInstall
                    ? row.WarningText ?? "当前无法安装此插件"
                    : $"安装 v{row.VersionText}");
        }
    }

    private void DrawRowContextMenu(PluginRowDto row, bool isBusy)
    {
        using var ctx = ImRaii.ContextPopupItem("##row_ctx");
        if (!ctx)
            return;

        if (!row.IsInstalled)
        {
            if (this.configuration.DoPluginTest && row.HasTestingAvailable)
            {
                using (ImRaii.Disabled(!row.CanInstallTesting || isBusy))
                {
                    if (ImGui.MenuItem("安装测试版"))
                    {
                        var cmd = this.backend.SubmitInstall(row.RepoUrl, row.InternalName, true);
                        if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                            this.modalsView.ShowError(cmd.ErrorMessage);
                    }
                }

                ImGui.Separator();
            }

            if (ImGui.MenuItem("标记全部为已查看"))
                this.backend.MarkAllSeen();

            if (ImGui.MenuItem(row.IsHidden ? "取消隐藏" : "隐藏"))
                this.backend.SetPluginHidden(row.PluginKey, !row.IsHidden);

            if (ImGui.MenuItem("重置数据"))
                this.modalsView.ShowResetConfigModal(row.PluginKey, row.DisplayName);

            return;
        }

        // 已安装插件右键菜单（不调用 GetPluginDetail 以免覆写右侧详情单槽缓存）
        if (this.configuration.DoPluginTest && !row.IsDev)
        {
            var optIn = this.configuration.PluginTestingOptIns?.Exists(x => x.InternalName == row.InternalName) ?? row.IsTesting;
            using (ImRaii.Disabled(row.IsTestingExclusive))
            {
                if (ImGui.MenuItem("接收测试版", optIn))
                {
                    var res = this.backend.SetTestingOptIn(row.PluginKey, !optIn);
                    if (!res.Success && !string.IsNullOrEmpty(res.ErrorMessage))
                        this.modalsView.ShowError(res.ErrorMessage);
                    else if (res.ShouldWarnDowngrade)
                        this.modalsView.ShowTestingDowngradeWarning();
                }
            }
        }

        if (ImGui.MenuItem(row.IsFavorite ? "取消收藏" : "收藏"))
            this.backend.SetPluginFavorite(row.PluginKey, !row.IsFavorite);

        if (ImGui.MenuItem(row.IsPinned ? "取消置顶" : "置顶"))
            this.backend.SetPluginPinned(row.PluginKey, !row.IsPinned);

        if (ImGui.MenuItem("标记全部为已查看"))
            this.backend.MarkAllSeen();

        ImGui.Separator();

        if (this.configuration.DevMode == true && ImGui.MenuItem("打开插件文件夹"))
            this.backend.OpenPluginFolder(row.PluginKey, "plugin");

        if (ImGui.MenuItem("打开配置文件"))
            this.backend.OpenPluginFolder(row.PluginKey, "configFile");

        if (ImGui.MenuItem("打开配置文件夹"))
            this.backend.OpenPluginFolder(row.PluginKey, "configDir");

        ImGui.Separator();

        if (ImGui.MenuItem("重置数据并重载插件"))
            this.modalsView.ShowResetConfigModal(row.PluginKey, row.DisplayName, row.IsTesting);
    }

    private void DrawRepoContextMenuPopup(
        IReadOnlyList<RepoGroupDto>? repoGroups,
        IReadOnlyList<RepoStatusDto> repos,
        bool safeMode)
    {
        const string popupId = "##XlInstallerRepoCtxPopup";

        if (this.openRepoMenuNextFrame && !string.IsNullOrEmpty(this.activeRepoMenuUrl))
        {
            ImGui.OpenPopup(popupId);
            this.openRepoMenuNextFrame = false;
        }

        using var popup = ImRaii.Popup(popupId);
        if (!popup || string.IsNullOrEmpty(this.activeRepoMenuUrl))
            return;

        var repoUrl = this.activeRepoMenuUrl;
        var isCollapsed = this.collapsedRepoGroups.Contains(repoUrl);

        if (ImGui.MenuItem(isCollapsed ? "展开该来源" : "折叠该来源的全部插件"))
        {
            if (!this.collapsedRepoGroups.Remove(repoUrl))
                this.collapsedRepoGroups.Add(repoUrl);
            this.collapsedVersion++;
        }

        if (repoGroups != null && ImGui.MenuItem("折叠全部"))
        {
            for (var i = 0; i < repoGroups.Count; i++)
                this.collapsedRepoGroups.Add(repoGroups[i].RepoUrl);
            this.collapsedVersion++;
        }

        if (this.collapsedRepoGroups.Count > 0 && ImGui.MenuItem("展开全部"))
        {
            this.collapsedRepoGroups.Clear();
            this.collapsedVersion++;
        }

        var isDevGroup = string.Equals(repoUrl, PluginInstallerBackend.DevPluginRepoKey, StringComparison.Ordinal);
        var repoRefreshing = false;
        if (!isDevGroup)
        {
            if (ImGui.MenuItem("复制仓库链接"))
                CopyRepoUrl(repoUrl);

            ImGui.Separator();

            var pinMode = RepoPinMode.None;
            for (var i = 0; i < repos.Count; i++)
            {
                if (string.Equals(repos[i].RepoUrl, repoUrl, StringComparison.OrdinalIgnoreCase))
                {
                    pinMode = repos[i].PinMode;
                    repoRefreshing = repos[i].State == PluginRepositoryState.InProgress;
                    break;
                }
            }

            if (ImGui.MenuItem(pinMode == RepoPinMode.Top ? "取消置顶该插件库" : "置顶该插件库"))
                this.backend.SetRepoPin(repoUrl, pinMode == RepoPinMode.Top ? RepoPinMode.None : RepoPinMode.Top);

            if (ImGui.MenuItem(pinMode == RepoPinMode.Bottom ? "取消置底该插件库" : "置底该插件库"))
                this.backend.SetRepoPin(repoUrl, pinMode == RepoPinMode.Bottom ? RepoPinMode.None : RepoPinMode.Bottom);

            ImGui.Separator();
        }

        var enableable = 0;
        var disableable = 0;
        var updatable = 0;
        if (repoGroups != null)
        {
            for (var i = 0; i < repoGroups.Count; i++)
            {
                if (string.Equals(repoGroups[i].RepoUrl, repoUrl, StringComparison.OrdinalIgnoreCase))
                {
                    enableable = repoGroups[i].EnableableCount;
                    disableable = repoGroups[i].DisableableCount;
                    updatable = repoGroups[i].UpdatableCount;
                    break;
                }
            }
        }

        var canBatch = !safeMode && !this.backend.ProfilesBusy;

        if (ImGui.MenuItem($"启用全部已安装插件（{enableable}）", false, canBatch && enableable > 0))
        {
            var cmd = this.backend.SubmitBatchSetEnabledByRepo(repoUrl, true);
            if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                this.modalsView.ShowError(cmd.ErrorMessage);
        }

        if (ImGui.MenuItem($"禁用全部已安装插件（{disableable}）", false, canBatch && disableable > 0))
        {
            var cmd = this.backend.SubmitBatchSetEnabledByRepo(repoUrl, false);
            if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                this.modalsView.ShowError(cmd.ErrorMessage);
        }

        if (ImGui.MenuItem($"更新全部已安装插件（{updatable}）", false, !safeMode && !repoRefreshing && updatable > 0))
        {
            var cmd = this.backend.SubmitBatchUpdateByRepo(repoUrl);
            if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                this.modalsView.ShowError(cmd.ErrorMessage);
        }
    }
}
