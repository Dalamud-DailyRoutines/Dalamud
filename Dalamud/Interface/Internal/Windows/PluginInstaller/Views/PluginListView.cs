using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件列表视图：按仓库分组或平铺展示插件，仅绘制可见行，并保持滚动位置。
/// </summary>
internal sealed class PluginListView
{
    private readonly CatalogQueryService            catalog;
    private readonly PluginOperationService         operations;
    private readonly RepoManagementService          repos;
    private readonly PluginHostService              host;
    private readonly ProfileService                 profiles;
    private readonly PluginImageCache               imageCache;
    private readonly DalamudConfiguration           configuration;
    private readonly PluginActions                  actions;
    private readonly ProfileAndFolderModalsView     profileModals;
    private readonly HashSet<string>                collapsedGroups = new(StringComparer.Ordinal);
    private readonly Dictionary<string, RepoStatus> repoStatusByURL = new(StringComparer.OrdinalIgnoreCase);

    private DisplayEntry[]                  displayEntries = [];
    private float[]                         entryOffsets   = [0f];
    private float                           rowHeight;
    private float                           groupHeaderHeight;
    private IReadOnlyList<PluginRow>?       lastRows;
    private IReadOnlyList<PluginListGroup>? lastGroups;
    private IReadOnlyList<RepoStatus>?      lastRepos;
    private bool                            lastIsGrouped;
    private int                             collapsedVersion;
    private int                             lastCollapsedVersion = -1;

    private float            savedScrollY;
    private bool             restoreScrollPending;
    private PluginListGroup? activeGroupMenu;
    private bool             openGroupMenuNextFrame;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginListView"/> class.
    /// </summary>
    /// <param name="catalog">插件目录查询服务。</param>
    /// <param name="operations">插件操作服务。</param>
    /// <param name="repos">仓库管理服务。</param>
    /// <param name="host">宿主交互服务。</param>
    /// <param name="profiles">方案与文件夹服务。</param>
    /// <param name="imageCache">插件图标与截图缓存。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="actions">插件操作。</param>
    /// <param name="profileModals">方案与文件夹弹窗视图。</param>
    public PluginListView
    (
        CatalogQueryService        catalog,
        PluginOperationService     operations,
        RepoManagementService      repos,
        PluginHostService          host,
        ProfileService             profiles,
        PluginImageCache           imageCache,
        DalamudConfiguration       configuration,
        PluginActions              actions,
        ProfileAndFolderModalsView profileModals
    )
    {
        this.catalog       = catalog    ?? throw new ArgumentNullException(nameof(catalog));
        this.operations    = operations ?? throw new ArgumentNullException(nameof(operations));
        this.repos         = repos      ?? throw new ArgumentNullException(nameof(repos));
        this.host          = host       ?? throw new ArgumentNullException(nameof(host));
        this.profiles      = profiles   ?? throw new ArgumentNullException(nameof(profiles));
        this.imageCache    = imageCache;
        this.configuration = configuration;
        this.actions       = actions;
        this.profileModals = profileModals ?? throw new ArgumentNullException(nameof(profileModals));
    }

    /// <summary>
    /// 请求在下一次绘制时恢复此前记录的滚动位置。
    /// </summary>
    public void RequestRestoreScroll() => this.restoreScrollPending = true;

    /// <summary>
    /// 重置滚动位置（切换分类、筛选、排序或搜索时调用）。
    /// </summary>
    public void ResetScroll()
    {
        this.savedScrollY         = 0f;
        this.restoreScrollPending = true;
    }

    /// <summary>
    /// 绘制插件列表。
    /// </summary>
    /// <param name="context">本帧的列表上下文。</param>
    /// <returns>被点击的插件键；没有点击时为空。</returns>
    public string? Draw(in PluginListContext context)
    {
        var result = context.Result;
        var rows   = result.Rows;
        var groups = context.GroupMode != PluginGroupMode.None && result.Groups is { Count: > 0 } g ?
                         g :
                         null;

        if (rows.Count == 0 && groups == null)
        {
            this.savedScrollY = 0f;
            this.DrawEmptyState(in context);
            return null;
        }

        this.EnsureDisplayEntries(rows, groups);
        this.EnsureRepoStatuses(result.Repos);

        var scale      = InstallerTheme.Scale;
        var origin     = ImGui.GetCursorScreenPos();
        var width      = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var viewTop    = ImGui.GetWindowPos().Y;
        var viewBottom = viewTop + ImGui.GetWindowHeight();
        var drawList   = ImGui.GetWindowDrawList();

        string? clickedPluginKey = null;

        // 前后各多绘制一项，使键盘与手柄导航可以移动到视口外的下一行
        var first = Math.Max(0, this.FindEntryAt(viewTop - origin.Y) - 1);

        for (var i = first; i < this.displayEntries.Length; i++)
        {
            var top = MathF.Round(origin.Y + this.entryOffsets[i]);
            if (top > viewBottom + this.rowHeight)
                break;

            var bottom = MathF.Round(origin.Y + this.entryOffsets[i + 1]);
            var min = origin with
            {
                Y = top
            };
            var max   = new Vector2(origin.X + width, bottom);
            var entry = this.displayEntries[i];

            if (entry.IsGroupHeader)
            {
                this.DrawGroupHeader(groups![entry.GroupIndex], min, max, drawList);
                continue;
            }

            var row = rows[entry.RowIndex];
            context.OperationsByPluginKey.TryGetValue(row.PluginKey, out var operation);
            var isBusy = context.BusyLockKeys.Contains(row.LockKey);
            if (this.DrawRow(entry.RowIndex, row, operation, isBusy, in context, context.GroupMode == PluginGroupMode.ByRepo, min, max, drawList))
                clickedPluginKey = row.PluginKey;
        }

        ImGui.SetCursorScreenPos(origin + new Vector2(0f, this.entryOffsets[^1]));
        ImGui.Dummy(new Vector2(1f, 8f * scale));

        // 须在提交总高度之后设置，否则会被上一帧的 ScrollMaxY 截断
        if (this.restoreScrollPending)
        {
            this.restoreScrollPending = false;
            ImGui.SetScrollY(this.savedScrollY);
        }
        else
        {
            this.savedScrollY = ImGui.GetScrollY();
        }

        // 菜单在列表末尾统一弹出，避免触发它的分组滚出视口后菜单消失
        this.DrawGroupContextMenuPopup(groups, result.Repos, result.SafeMode, context.OpenRepositories);

        return clickedPluginKey;
    }

    private static string FormatOperationText(PluginOperationSnapshot operation)
    {
        if (operation is not { Stage: PluginOperationStage.Downloading, Download: { } download })
            return PluginInstallerFormatting.FormatOperationProgressText(operation.Stage, operation.Download);

        var progress = download.Fraction is { } fraction ?
                           $"{fraction * 100f:0}%" :
                           PluginInstallerFormatting.FormatBytes(download.BytesReceived);
        var rate = PluginInstallerFormatting.FormatTransferRate(download.BytesPerSecond);
        return rate.Length > 0 ?
                   $"{progress}  {rate}" :
                   progress;
    }

    private static void DrawFailedOperationButton(PluginOperationSnapshot operation)
    {
        var message = string.IsNullOrWhiteSpace(operation.ErrorMessage) ?
                          "上次操作失败。" :
                          operation.ErrorMessage;
        if (InstallerWidgets.IconButton("##failed", FontAwesomeIcon.ExclamationTriangle, $"{message}\n点击查看日志", InstallerTheme.Error))
            Service<DalamudInterface>.Get().OpenLogWindow();
    }

    private void DrawEmptyState(in PluginListContext context)
    {
        if (!this.catalog.IsReady)
        {
            InstallerWidgets.EmptyState(FontAwesomeIcon.HourglassHalf, "正在加载插件");
            return;
        }

        var isSearching = !string.IsNullOrWhiteSpace(context.SearchText);

        if (isSearching)
        {
            var matches = context.Result.CrossViewSearchMatchCount;

            if (InstallerWidgets.EmptyState
                (
                    FontAwesomeIcon.Search,
                    $"未找到与“{context.SearchText.Trim()}”匹配的插件",
                    matches > 0 ?
                        null :
                        "请更换关键词，或调整筛选条件。",
                    matches > 0 ?
                        $"在全部插件中查看{matches}个结果" :
                        null
                ))
            {
                context.SearchAllPlugins();
            }

            return;
        }

        var emptyState = (context.Group, context.Category) switch
        {
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.All) =>
                new EmptyStateInfo(FontAwesomeIcon.BoxOpen, "尚未安装插件", null),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.UpdateablePlugins) =>
                new EmptyStateInfo(FontAwesomeIcon.CheckCircle, "所有插件均为最新版本", null),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.FavoritePlugins) =>
                new EmptyStateInfo(FontAwesomeIcon.Star, "尚未收藏插件", "右键点击已安装的插件即可收藏。"),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.EnabledPlugins) =>
                new EmptyStateInfo(FontAwesomeIcon.PowerOff, "没有启用的插件", null),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.DisabledPlugins) =>
                new EmptyStateInfo(FontAwesomeIcon.PowerOff, "没有禁用的插件", null),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.DevInstalled) =>
                new EmptyStateInfo(FontAwesomeIcon.Wrench, "没有本地插件", null),
            _ => new EmptyStateInfo
            (
                FontAwesomeIcon.BoxOpen,
                "没有符合条件的插件",
                context.HasActiveFilters ?
                    "请尝试调整筛选条件。" :
                    null
            )
        };

        var     isInstalledRoot = context is { Group: PluginCategoryManager.GroupKind.Installed, Category: PluginCategoryManager.CategoryKind.All };
        var     isDevInstalled  = context is { Group: PluginCategoryManager.GroupKind.Installed, Category: PluginCategoryManager.CategoryKind.DevInstalled };
        string? actionLabel     = null;

        if (isInstalledRoot)
            actionLabel = "浏览全部插件";
        else if (isDevInstalled)
            actionLabel = "配置本地路径";

        if (InstallerWidgets.EmptyState
            (
                emptyState.Icon,
                emptyState.Title,
                emptyState.Hint,
                actionLabel
            ))
        {
            if (isInstalledRoot)
                context.SearchAllPlugins();
            else if (isDevInstalled)
                context.OpenLocalPluginSettings();
        }
    }

    private void EnsureDisplayEntries(IReadOnlyList<PluginRow> rows, IReadOnlyList<PluginListGroup>? groups)
    {
        var newRowHeight         = InstallerTheme.RowHeight;
        var newGroupHeaderHeight = MathF.Round(MathF.Max(InstallerTheme.ControlHeight, InstallerTheme.ByDensity(36f, 28f) * InstallerTheme.Scale));

        if (ReferenceEquals(this.lastRows, rows)                &&
            this.rowHeight.Equals(newRowHeight)                 &&
            this.groupHeaderHeight.Equals(newGroupHeaderHeight) &&
            ReferenceEquals(this.lastGroups, groups)            &&
            this.lastIsGrouped        == (groups != null)       &&
            this.lastCollapsedVersion == this.collapsedVersion)
        {
            return;
        }

        this.rowHeight            = newRowHeight;
        this.groupHeaderHeight    = newGroupHeaderHeight;
        this.lastRows             = rows;
        this.lastGroups           = groups;
        this.lastIsGrouped        = groups != null;
        this.lastCollapsedVersion = this.collapsedVersion;

        var entries = new List<DisplayEntry>(rows.Count + (groups?.Count ?? 0));

        if (groups == null)
        {
            for (var i = 0; i < rows.Count; i++)
                entries.Add(new DisplayEntry(-1, i));
        }
        else
        {
            for (var g = 0; g < groups.Count; g++)
            {
                var group = groups[g];
                entries.Add(new DisplayEntry(g, -1));
                if (this.collapsedGroups.Contains(group.Key))
                    continue;

                var end = Math.Min(rows.Count, group.StartIndex + group.Count);
                for (var r = Math.Max(0, group.StartIndex); r < end; r++)
                    entries.Add(new DisplayEntry(g, r));
            }
        }

        this.displayEntries = [.. entries];
        this.entryOffsets   = new float[entries.Count + 1];
        for (var i = 0; i < entries.Count; i++)
            this.entryOffsets[i + 1] = this.entryOffsets[i] +
                                       (entries[i].IsGroupHeader ?
                                            this.groupHeaderHeight :
                                            this.rowHeight);
    }

    private void EnsureRepoStatuses(IReadOnlyList<RepoStatus> repos)
    {
        if (ReferenceEquals(this.lastRepos, repos))
            return;

        this.lastRepos = repos;
        this.repoStatusByURL.Clear();
        foreach (var repo in repos)
            this.repoStatusByURL.TryAdd(repo.RepoURL, repo);
    }

    private int FindEntryAt(float offset)
    {
        var index = Array.BinarySearch(this.entryOffsets, offset);
        return Math.Clamp
        (
            index >= 0 ?
                index :
                ~index - 1,
            0,
            this.displayEntries.Length - 1
        );
    }

    private void ToggleGroup(string groupKey)
    {
        if (!this.collapsedGroups.Remove(groupKey))
            this.collapsedGroups.Add(groupKey);
        this.collapsedVersion++;
    }

    private void RequestGroupMenu(PluginListGroup group)
    {
        this.activeGroupMenu        = group;
        this.openGroupMenuNextFrame = true;
    }

    private void DrawGroupHeader(PluginListGroup group, Vector2 min, Vector2 max, ImDrawListPtr drawList)
    {
        using var id = ImRaii.PushId($"group|{group.Kind}|{group.Key}");

        var scale      = InstallerTheme.Scale;
        var centerY    = (min.Y + max.Y) * 0.5f;
        var textY      = centerY - (ImGui.GetTextLineHeight() * 0.5f);
        var menuSize   = InstallerWidgets.IconButtonSize;
        var menuX      = max.X - menuSize - (6f * scale);
        var isRepo     = group.Kind == PluginListGroupKind.Repo;
        var isFolder   = group.Kind == PluginListGroupKind.Folder;
        var isDevGroup = isRepo && string.Equals(group.RepoURL, PluginCatalog.DEV_PLUGIN_REPO_KEY, StringComparison.Ordinal);

        RepoStatus? status = null;
        if (isRepo && !string.IsNullOrEmpty(group.RepoURL))
            this.repoStatusByURL.TryGetValue(group.RepoURL, out status);

        ImGui.SetCursorScreenPos(min);
        if (ImGui.InvisibleButton("##toggle_group", new Vector2(MathF.Max(1f, menuX - min.X), max.Y - min.Y)))
            this.ToggleGroup(group.Key);

        var isHovered = ImGui.IsItemHovered();
        if (ImGui.IsItemClicked(ImGuiMouseButton.Right))
            this.RequestGroupMenu(group);

        if (isHovered && isRepo && !isDevGroup && !string.IsNullOrEmpty(group.RepoURL))
        {
            var pinText = status?.PinMode switch
            {
                RepoPinMode.Top    => "\n已置顶",
                RepoPinMode.Bottom => "\n已置底",
                _                  => string.Empty
            };
            ImGui.SetTooltip($"{group.RepoURL}{pinText}");
        }

        var isCollapsed = this.collapsedGroups.Contains(group.Key);
        InstallerWidgets.DrawIcon
        (
            drawList,
            isCollapsed ?
                FontAwesomeIcon.ChevronRight :
                FontAwesomeIcon.ChevronDown,
            new Vector2(min.X + (10f * scale) + (7f * InstallerTheme.GlyphScale), centerY),
            isHovered ?
                InstallerTheme.Text :
                InstallerTheme.TextMuted,
            0.65f
        );

        var x = min.X + (10f * scale) + (22f * InstallerTheme.GlyphScale);

        if (isFolder)
        {
            InstallerWidgets.DrawIcon
            (
                drawList,
                isCollapsed ?
                    FontAwesomeIcon.Folder :
                    FontAwesomeIcon.FolderOpen,
                new Vector2(x + (6f * InstallerTheme.GlyphScale), centerY),
                InstallerTheme.AccentText,
                0.78f
            );
            x += 20f * InstallerTheme.GlyphScale;
        }

        var countText = $"{group.Count}";
        var updateText = group.UpdatableCount > 0 ?
                             $"{group.UpdatableCount}个可更新" :
                             null;
        var missingText = group.MissingCount > 0 ?
                              $"{group.MissingCount}个缺失" :
                              null;
        var isPinned = status?.PinMode == RepoPinMode.Top;
        var reserved = ImGui.CalcTextSize(countText).X +
                       (updateText == null ?
                            0f :
                            ImGui.CalcTextSize(updateText).X + (10f * scale)) +
                       (missingText == null ?
                            0f :
                            ImGui.CalcTextSize(missingText).X + (10f * scale)) +
                       (isPinned ?
                            18f * InstallerTheme.GlyphScale :
                            0f) +
                       (26f * scale);
        var name = InstallerText.Fit
        (
            group.DisplayName,
            MathF.Max(40f * scale, menuX - x - reserved)
        );
        drawList.AddText(new Vector2(x, textY), InstallerTheme.U32(InstallerTheme.Text), name.Text ?? string.Empty);
        x += name.Width + (8f * scale);

        if (isPinned)
        {
            InstallerWidgets.DrawIcon
                (drawList, FontAwesomeIcon.Thumbtack, new Vector2(x + (5f * InstallerTheme.GlyphScale), centerY), InstallerTheme.TextMuted, 0.7f);
            x += 18f * InstallerTheme.GlyphScale;
        }

        drawList.AddText(new Vector2(x, textY), InstallerTheme.U32(InstallerTheme.TextMuted), countText);
        x += ImGui.CalcTextSize(countText).X + (10f * scale);

        if (updateText != null)
        {
            drawList.AddText(new Vector2(x, textY), InstallerTheme.U32(InstallerTheme.AccentText), updateText);
            x += ImGui.CalcTextSize(updateText).X + (10f * scale);
        }

        if (missingText != null)
        {
            drawList.AddText(new Vector2(x, textY), InstallerTheme.U32(InstallerTheme.Warning), missingText);
            x += ImGui.CalcTextSize(missingText).X + (10f * scale);
        }

        if (menuX - x > 8f * scale)
        {
            var lineY = MathF.Round(centerY);
            drawList.AddRectFilled(new Vector2(x, lineY), new Vector2(menuX - (4f * scale), lineY + 1f), InstallerTheme.U32(InstallerTheme.Divider));
        }

        ImGui.SetCursorScreenPos(new Vector2(menuX, centerY - (menuSize * 0.5f)));
        var menuTooltip = group.Kind switch
        {
            PluginListGroupKind.Repo   => "仓库操作",
            PluginListGroupKind.Folder => "文件夹操作",
            _                          => "分组操作"
        };
        if (InstallerWidgets.IconButton("##group_menu", FontAwesomeIcon.EllipsisH, menuTooltip, InstallerTheme.TextMuted))
            this.RequestGroupMenu(group);
    }

    private bool DrawRow
    (
        int                      rowIndex,
        PluginRow                row,
        PluginOperationSnapshot? operation,
        bool                     isBusy,
        in PluginListContext     context,
        bool                     isGrouped,
        Vector2                  min,
        Vector2                  max,
        ImDrawListPtr            drawList
    )
    {
        using var id = ImRaii.PushId($"{row.PluginKey}#{rowIndex}");

        var scale      = InstallerTheme.Scale;
        var isSelected = string.Equals(row.PluginKey, context.SelectedPluginKey, StringComparison.Ordinal);
        var isHovered = ImGui.IsWindowHovered(ImGuiHoveredFlags.AllowWhenBlockedByActiveItem) &&
                        ImGui.IsMouseHoveringRect(min, max);

        if (isSelected || isHovered)
        {
            drawList.AddRectFilled
            (
                min + new Vector2(0f, scale),
                max - new Vector2(0f, scale),
                InstallerTheme.U32
                (
                    isSelected ?
                        InstallerTheme.Selected :
                        InstallerTheme.RowHover
                ),
                InstallerTheme.Rounding
            );
        }

        var activeOperation = operation != null && OperationBarView.IsActiveStage(operation.Stage) ?
                                  operation :
                                  null;
        var right = max.X - (ROW_PADDING_X * scale);
        var actionsLeft = activeOperation != null ?
                              this.DrawOperationStatus(activeOperation, right, min, max, drawList) :
                              this.DrawRowActions(row, operation, isBusy, max.X - min.X, right, min, max, drawList);

        ImGui.SetCursorScreenPos(min);
        var clicked       = ImGui.InvisibleButton("##row", new Vector2(MathF.Max(1f, actionsLeft - min.X - (ITEM_GAP * scale)), max.Y - min.Y));
        var isTextHovered = ImGui.IsItemHovered();

        using (InstallerWidgets.PushMenuStyle())
        using (var menu = ImRaii.ContextPopupItem("##row_menu"))
        {
            if (menu)
                this.actions.DrawMenuItems(row, isBusy);
        }

        var iconSize = InstallerTheme.ByDensity(44f, 34f) * scale;
        var iconMin  = new Vector2(min.X + (ROW_PADDING_X * scale), MathF.Round(min.Y + ((max.Y - min.Y - iconSize) * 0.5f)));
        this.DrawRowIcon(row, iconMin, iconSize, drawList);
        this.DrawRowText
        (
            row,
            in context,
            isGrouped,
            iconMin.X   + iconSize + (12f * scale),
            actionsLeft - (12f            * scale),
            (min.Y + max.Y) * 0.5f,
            isTextHovered,
            drawList
        );

        if (activeOperation?.Download?.Fraction is { } fraction && activeOperation.Stage == PluginOperationStage.Downloading)
        {
            InstallerWidgets.DrawProgressLine
            (
                drawList,
                min with
                {
                    Y = max.Y - (3f * scale)
                },
                new Vector2(max.X - min.X, 2f * scale),
                fraction,
                false
            );
        }

        return clicked;
    }

    private void DrawRowIcon(PluginRow row, Vector2 min, float size, ImDrawListPtr drawList)
    {
        var alpha = (row.IsInstalled && !row.IsWantedByProfile) || (!row.IsInstalled && (row.IsOutdated || row.IsIncompatible)) ?
                        0.45f :
                        1f;
        var source = new PluginImageSource
        (
            row.IconKey ?? row.PluginKey,
            row.InternalName,
            row.IconURL,
            null,
            row.Dip17Channel,
            row.DevPluginDirectory
        );

        var texture = this.imageCache.DefaultIcon;

        if (this.imageCache.TryGetIcon(in source, out var cached, out var loadedSince) && cached != null)
        {
            texture = cached;

            if (loadedSince is { } since && !(this.configuration.ReduceMotions ?? false))
            {
                var progress = Math.Clamp((float)(DateTime.Now - since).TotalSeconds / 0.3f, 0f, 1f);
                alpha *= 1f - MathF.Pow(1f - progress, 3f);
            }
        }

        drawList.AddImageRounded
        (
            texture.Handle,
            min,
            min + new Vector2(size),
            Vector2.Zero,
            Vector2.One,
            InstallerTheme.U32(new Vector4(1f, 1f, 1f, alpha)),
            MathF.Min(InstallerTheme.Rounding * 1.5f, size * 0.25f)
        );
    }

    private void DrawRowText
    (
        PluginRow            row,
        in PluginListContext context,
        bool                 isGrouped,
        float                left,
        float                right,
        float                centerY,
        bool                 isHovered,
        ImDrawListPtr        drawList
    )
    {
        var scale    = InstallerTheme.Scale;
        var maxWidth = right - left;
        if (maxWidth < 16f * scale)
            return;

        var lineHeight = ImGui.GetTextLineHeight();
        var line1Y     = MathF.Round(centerY - lineHeight - (1.5f * scale));
        var line2Y     = MathF.Round(centerY + (2.5f              * scale));

        // 名称优先，其次标签，最后才是版本与来源
        var badge = this.GetRowBadge(row, context.Category);
        var badgeWidth = badge.Label == null ?
                             0f :
                             InstallerWidgets.GetBadgeWidth(badge.Label) + (8f * scale);
        if (badgeWidth > maxWidth * 0.5f)
            badgeWidth = 0f;

        var glyphWidth = (row.IsPinned ?
                              16f * InstallerTheme.GlyphScale :
                              0f) +
                         (row.IsFavorite ?
                              18f * InstallerTheme.GlyphScale :
                              0f);
        var name = InstallerText.Fit(row.DisplayName, maxWidth - badgeWidth - glyphWidth);
        var nameColor = row.IsInstalled && !row.IsWantedByProfile ?
                            InstallerTheme.TextSecondary :
                            InstallerTheme.Text;
        drawList.AddText(new Vector2(left, line1Y), InstallerTheme.U32(nameColor), name.Text ?? string.Empty);
        var x = left + name.Width + (8f * scale);

        var glyphY = line1Y + (lineHeight * 0.5f);

        if (row.IsFavorite)
        {
            InstallerWidgets.DrawIcon(drawList, FontAwesomeIcon.Star, new Vector2(x + (6f * InstallerTheme.GlyphScale), glyphY), InstallerTheme.Warning, 0.72f);
            x += 18f * InstallerTheme.GlyphScale;
        }

        if (row.IsPinned)
        {
            InstallerWidgets.DrawIcon
                (drawList, FontAwesomeIcon.Thumbtack, new Vector2(x + (4f * InstallerTheme.GlyphScale), glyphY), InstallerTheme.TextMuted, 0.72f);
            x += 16f * InstallerTheme.GlyphScale;
        }

        if (badge.Label != null && badgeWidth > 0f)
        {
            InstallerWidgets.DrawBadge(drawList, badge.Label, badge.Color, new Vector2(x, line1Y));
            x += badgeWidth;
        }

        x = DrawVersion(row, x, right, line1Y, drawList);
        if (!isGrouped && !row.IsDev)
            DrawRepoSource(row, x, right, line1Y, drawList);

        if (!string.IsNullOrEmpty(row.WarningText))
        {
            var warning = InstallerText.Fit(row.WarningText, maxWidth);
            drawList.AddText(new Vector2(left, line2Y), InstallerTheme.U32(InstallerTheme.Error), warning.Text ?? string.Empty);
            if (isHovered && ImGui.GetMousePos().Y >= line2Y)
                ImGui.SetTooltip(row.WarningText);
            return;
        }

        var author = string.IsNullOrWhiteSpace(row.Author) ?
                         "未知作者" :
                         row.Author;
        if (!string.IsNullOrWhiteSpace(row.DevNickname))
            author = $"{author}（{row.DevNickname}）";
        var authorText = InstallerText.Fit
        (
            author,
            maxWidth *
            (string.IsNullOrEmpty(row.PunchlineFirstLine) ?
                 1f :
                 0.4f)
        );
        drawList.AddText(new Vector2(left, line2Y), InstallerTheme.U32(InstallerTheme.TextSecondary), authorText.Text ?? string.Empty);

        var summaryX = left + authorText.Width + (10f * scale);
        var summary  = InstallerText.Fit(row.PunchlineFirstLine, right - summaryX);
        if (summary.Text != null)
            drawList.AddText(new Vector2(summaryX, line2Y), InstallerTheme.U32(InstallerTheme.TextMuted), summary.Text);
    }

    private static float DrawVersion(PluginRow row, float x, float right, float y, ImDrawListPtr drawList)
    {
        var scale = InstallerTheme.Scale;
        if (string.IsNullOrWhiteSpace(row.VersionText))
            return x;

        var currentWidth = ImGui.CalcTextSize(row.VersionText).X;

        if (row.AvailableUpdateVersion == null || row.IsDev)
        {
            if (x + currentWidth > right)
                return x;

            drawList.AddText(new Vector2(x, y), InstallerTheme.U32(InstallerTheme.TextMuted), row.VersionText);
            return x + currentWidth + (10f * scale);
        }

        // 空间不足时只保留新版本号
        var arrowWidth = 20f * InstallerTheme.GlyphScale;
        var nextWidth  = ImGui.CalcTextSize(row.AvailableUpdateVersion).X;

        if (x + currentWidth + arrowWidth + nextWidth <= right)
        {
            drawList.AddText(new Vector2(x, y), InstallerTheme.U32(InstallerTheme.TextMuted), row.VersionText);
            x += currentWidth;
        }
        else if (x + arrowWidth + nextWidth > right)
        {
            return x;
        }

        InstallerWidgets.DrawIcon
        (
            drawList,
            FontAwesomeIcon.ArrowRight,
            new Vector2(x + (arrowWidth * 0.5f), y + (ImGui.GetTextLineHeight() * 0.5f)),
            InstallerTheme.AccentText,
            0.65f
        );
        x += arrowWidth;
        drawList.AddText(new Vector2(x, y), InstallerTheme.U32(InstallerTheme.AccentText), row.AvailableUpdateVersion);
        return x + nextWidth + (10f * scale);
    }

    private static void DrawRepoSource(PluginRow row, float x, float right, float y, ImDrawListPtr drawList)
    {
        var scale = InstallerTheme.Scale;
        if (right - x < 60f * scale)
            return;

        var name = InstallerText.Fit(row.RepoDisplayName, right - x);
        drawList.AddText(new Vector2(x, y), InstallerTheme.U32(InstallerTheme.TextMuted), name.Text ?? string.Empty);
    }

    /// <summary>
    /// 每行最多显示一个标签，按“是否需要用户处理”排序；可由按钮或开关看出的状态不再重复标注。
    /// </summary>
    private (string? Label, Vector4 Color) GetRowBadge(PluginRow row, PluginCategoryManager.CategoryKind category)
    {
        if (row.RecentUpdate == RecentUpdateOutcome.Failed)
            return ("更新失败", InstallerTheme.Error);
        if (row.ScheduledForDeletion)
            return ("重启后删除", InstallerTheme.Warning);
        if (row.IsBanned)
            return ("已封禁", InstallerTheme.Error);
        if (row.IsIncompatible)
            return ("不兼容", InstallerTheme.Error);
        if (row.IsOutdated)
            return ("待适配", InstallerTheme.Error);
        if (row.RecentUpdate == RecentUpdateOutcome.Succeeded)
            return ("已更新", InstallerTheme.Success);
        if (row.IsDev && category != PluginCategoryManager.CategoryKind.DevInstalled)
            return ("本地", InstallerTheme.TextSecondary);
        if (row.IsTestingExclusive)
            return ("仅测试版", InstallerTheme.Warning);
        if (row.IsTesting)
            return ("测试版", InstallerTheme.Warning);
        if (row is { IsNew: true, IsInstalled: false })
            return ("新", InstallerTheme.AccentText);
        if (row.HasTestingAvailable && this.configuration.DoPluginTest)
            return ("有测试版", InstallerTheme.TextSecondary);

        return default;
    }

    /// <summary>
    /// 绘制进行中操作的文字进度与取消按钮，返回占用区域的左边界。
    /// </summary>
    private float DrawOperationStatus(PluginOperationSnapshot operation, float right, Vector2 min, Vector2 max, ImDrawListPtr drawList)
    {
        var scale   = InstallerTheme.Scale;
        var centerY = (min.Y + max.Y) * 0.5f;
        var x       = right;

        if (operation.CanCancel)
        {
            x -= InstallerWidgets.IconButtonSize;
            ImGui.SetCursorScreenPos(new Vector2(x, centerY - (InstallerWidgets.IconButtonSize * 0.5f)));
            if (InstallerWidgets.IconButton("##cancel", FontAwesomeIcon.Times, "取消"))
                this.operations.CancelOperation(operation.OperationId);
            x -= ITEM_GAP * scale;
        }

        var text = InstallerText.Fit(FormatOperationText(operation), (max.X - min.X) * 0.4f);
        x -= text.Width;
        drawList.AddText
        (
            new Vector2(x, centerY - (ImGui.GetTextLineHeight() * 0.5f)),
            InstallerTheme.U32(InstallerTheme.TextSecondary),
            text.Text ?? string.Empty
        );
        return x;
    }

    /// <summary>
    /// 从右向左绘制行内操作，返回占用区域的左边界。
    /// </summary>
    private float DrawRowActions
    (
        PluginRow                row,
        PluginOperationSnapshot? operation,
        bool                     isBusy,
        float                    rowWidth,
        float                    right,
        Vector2                  min,
        Vector2                  max,
        ImDrawListPtr            drawList
    )
    {
        var scale = InstallerTheme.Scale;
        var gap   = ITEM_GAP * scale;
        var top   = MathF.Round(((min.Y + max.Y) * 0.5f) - (InstallerTheme.ControlHeight * 0.5f));
        var x     = right;

        if (row.IsInstalled)
        {
            Place(InstallerWidgets.ToggleWidth);
            this.actions.DrawToggle(row, isBusy);
            x -= gap;

            if (!row.IsToggleChecked && row.CanDelete)
            {
                Place(InstallerWidgets.IconButtonSize);
                this.actions.DrawDeleteIconButton(row, isBusy);
            }

            if (row.IsLoaded && rowWidth >= COMPACT_ROW_WIDTH * scale)
            {
                if (row.HasConfigUI)
                {
                    Place(InstallerWidgets.IconButtonSize);
                    if (InstallerWidgets.IconButton("##settings", FontAwesomeIcon.Cog, "打开设置"))
                        this.host.OpenConfigUI(row.PluginKey);
                }

                if (row.HasMainUI)
                {
                    Place(InstallerWidgets.IconButtonSize);
                    if (InstallerWidgets.IconButton("##open", FontAwesomeIcon.ArrowUpRightFromSquare, "打开主界面"))
                        this.host.OpenMainUI(row.PluginKey);
                }
            }

            if (row.AvailableUpdateVersion != null && !row.IsDev)
            {
                const string LABEL = "更新";
                Place(InstallerWidgets.GetButtonWidth(LABEL));
                this.actions.DrawUpdateButton(row, isBusy, LABEL);
            }
        }
        else if (!string.IsNullOrEmpty(row.InstalledFromOtherRepoName))
        {
            const string LABEL = "来自其他仓库";
            var          size  = ImGui.CalcTextSize(LABEL);
            Place(size.X);
            ImGui.InvisibleButton
            (
                "##other_repo",
                size with
                {
                    Y = InstallerTheme.ControlHeight
                }
            );
            InstallerWidgets.Tooltip($"此插件从 {row.InstalledFromOtherRepoName} 安装，卸载后才能改用当前来源。");
            drawList.AddText
            (
                new Vector2(x + gap, top + ((InstallerTheme.ControlHeight - size.Y) * 0.5f)),
                InstallerTheme.U32(InstallerTheme.TextMuted),
                LABEL
            );
        }
        else
        {
            const string LABEL = "安装";
            Place(InstallerWidgets.GetButtonWidth(LABEL));
            this.actions.DrawInstallButton(row, isBusy, LABEL, ButtonKind.Secondary);
        }

        if (operation is { Stage: PluginOperationStage.Failed })
        {
            Place(InstallerWidgets.IconButtonSize);
            DrawFailedOperationButton(operation);
        }

        return x + gap;

        void Place(float width)
        {
            x -= width;
            ImGui.SetCursorScreenPos(new Vector2(x, top));
            x -= gap;
        }
    }

    private void DrawGroupContextMenuPopup
    (
        IReadOnlyList<PluginListGroup>? groups,
        IReadOnlyList<RepoStatus>       repos,
        bool                            safeMode,
        Action?                         onOpenRepositoriesRequested
    )
    {
        const string POPUP_ID = "##XlInstallerGroupCtxPopup";

        if (this.openGroupMenuNextFrame && this.activeGroupMenu != null)
        {
            ImGui.OpenPopup(POPUP_ID);
            this.openGroupMenuNextFrame = false;
        }

        using var menuStyle = InstallerWidgets.PushMenuStyle();
        using var popup     = ImRaii.Popup(POPUP_ID);
        if (!popup || this.activeGroupMenu == null)
            return;

        var group       = this.activeGroupMenu;
        var isCollapsed = this.collapsedGroups.Contains(group.Key);

        if (ImGui.MenuItem
            (
                isCollapsed ?
                    "展开分组" :
                    "折叠分组"
            ))
            this.ToggleGroup(group.Key);

        if (groups != null && ImGui.MenuItem("折叠全部"))
        {
            foreach (var item in groups)
                this.collapsedGroups.Add(item.Key);
            this.collapsedVersion++;
        }

        if (this.collapsedGroups.Count > 0 && ImGui.MenuItem("展开全部"))
        {
            this.collapsedGroups.Clear();
            this.collapsedVersion++;
        }

        ImGui.Separator();

        var repoRefreshing = false;

        switch (group.Kind)
        {
            case PluginListGroupKind.Repo when !string.IsNullOrEmpty(group.RepoURL):
            {
                var repoURL    = group.RepoURL;
                var isDevGroup = string.Equals(repoURL, PluginCatalog.DEV_PLUGIN_REPO_KEY, StringComparison.Ordinal);

                if (!isDevGroup)
                {
                    if (ImGui.MenuItem("复制仓库链接"))
                        InstallerClipboard.Copy(repoURL, "仓库链接");

                    var pinMode = RepoPinMode.None;

                    foreach (var repo in repos)
                    {
                        if (string.Equals(repo.RepoURL, repoURL, StringComparison.OrdinalIgnoreCase))
                        {
                            pinMode        = repo.PinMode;
                            repoRefreshing = repo.State == PluginRepositoryState.InProgress;
                            break;
                        }
                    }

                    if (ImGui.MenuItem
                        (
                            repoRefreshing ?
                                "正在刷新仓库……" :
                                "刷新仓库",
                            false,
                            !repoRefreshing
                        ))
                        this.repos.RefreshSingleRepo(repoURL);

                    if (onOpenRepositoriesRequested != null && ImGui.MenuItem("管理仓库"))
                        onOpenRepositoriesRequested();

                    ImGui.Separator();

                    if (ImGui.MenuItem
                        (
                            pinMode == RepoPinMode.Top ?
                                "取消置顶" :
                                "置顶仓库"
                        ))
                        this.repos.SetRepoPin
                        (
                            repoURL,
                            pinMode == RepoPinMode.Top ?
                                RepoPinMode.None :
                                RepoPinMode.Top
                        );

                    if (ImGui.MenuItem
                        (
                            pinMode == RepoPinMode.Bottom ?
                                "取消置底" :
                                "置底仓库"
                        ))
                        this.repos.SetRepoPin
                        (
                            repoURL,
                            pinMode == RepoPinMode.Bottom ?
                                RepoPinMode.None :
                                RepoPinMode.Bottom
                        );

                    ImGui.Separator();
                }
                else if (onOpenRepositoriesRequested != null)
                {
                    if (ImGui.MenuItem("管理仓库"))
                        onOpenRepositoriesRequested();

                    ImGui.Separator();
                }

                break;
            }

            case PluginListGroupKind.Folder when group.FolderGUID is { } folderGUID:
            {
                if (group.MissingCount > 0 && ImGui.MenuItem($"安装缺失插件（{group.MissingCount}）", false, !safeMode))
                    this.profileModals.ShowFolderMissingPlugins(folderGUID, group.DisplayName);

                if (ImGui.MenuItem("重命名……"))
                {
                    var targetGUID = folderGUID;
                    this.profileModals.ShowTextPrompt
                    (
                        "重命名文件夹",
                        group.DisplayName,
                        "保存",
                        name => this.actions.Report(this.profiles.RenameFolder(targetGUID, name))
                    );
                }

                using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.Error))
                {
                    if (ImGui.MenuItem("删除文件夹"))
                        this.actions.Report(this.profiles.DeleteFolder(folderGUID));
                }

                ImGui.Separator();
                break;
            }
        }

        // 统一批量操作模型（仓库、自定义文件夹、未分类共用）
        var (kind, key, displayName, _, _, _, count, enableableCount, disableableCount, updatableCount, missingCount) =
            groups?.FirstOrDefault(g => g.Kind == group.Kind && string.Equals(g.Key, group.Key, StringComparison.Ordinal)) ?? group;
        var canBatch = !safeMode && !this.profiles.IsBusy;

        if (ImGui.MenuItem($"全部启用（{enableableCount}）", false, canBatch && enableableCount > 0))
            this.actions.Report(this.operations.SubmitBatchSetEnabledByGroup(kind, key, true));

        if (ImGui.MenuItem($"全部禁用（{disableableCount}）", false, canBatch && disableableCount > 0))
            this.actions.Report(this.operations.SubmitBatchSetEnabledByGroup(kind, key, false));

        if (ImGui.MenuItem($"全部更新（{updatableCount}）", false, !safeMode && !repoRefreshing && updatableCount > 0))
            this.actions.Report(this.operations.SubmitBatchUpdateByGroup(kind, key));

        ImGui.Separator();

        if (ImGui.MenuItem("导出分享码", false, count > 0 || missingCount > 0))
        {
            var exported = this.profiles.ExportShareCodeFromGroup(kind, key);
            if (exported.Success && !string.IsNullOrEmpty(exported.Value))
                InstallerClipboard.Copy(exported.Value, "分享码");
            else if (!string.IsNullOrEmpty(exported.ErrorMessage))
                this.actions.Report(CommandResult.Fail(exported.ErrorMessage));
        }

        if (ImGui.MenuItem("保存为方案……", false, count > 0))
        {
            this.profileModals.ShowTextPrompt
            (
                "保存为方案",
                displayName,
                "创建",
                name =>
                {
                    var created = this.profiles.CreateProfileFromGroup(kind, key, name);
                    if (!created.Success && !string.IsNullOrEmpty(created.ErrorMessage))
                        this.actions.Report(CommandResult.Fail(created.ErrorMessage));
                }
            );
        }
    }

    private readonly record struct DisplayEntry
    (
        int GroupIndex,
        int RowIndex
    )
    {
        public bool IsGroupHeader => this.RowIndex < 0;
    }

    private readonly record struct EmptyStateInfo
    (
        FontAwesomeIcon Icon,
        string          Title,
        string?         Hint
    );

    #region 常量

    private const float ROW_PADDING_X = 10f;
    private const float ITEM_GAP      = 4f;

    /// <summary>
    /// 行宽低于此值时隐藏“打开 / 设置”图标，改由右键菜单与详情提供，优先保证名称可读。
    /// </summary>
    private const float COMPACT_ROW_WIDTH = 400f;

    #endregion
}
