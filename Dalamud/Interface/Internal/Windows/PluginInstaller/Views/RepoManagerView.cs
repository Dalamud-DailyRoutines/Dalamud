using System.Collections.Generic;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件仓库管理页。
/// </summary>
internal sealed class RepoManagerView : IDisposable
{
    private readonly RepoManagementService    repos;
    private readonly List<RepoManagementItem> visibleRepos = [];

    private          RepoManagementOverview? cachedOverview;
    private          double                  lastFetchTime     = double.NegativeInfinity;
    private volatile bool                    overviewDirty     = true;
    private          bool                    visibleReposDirty = true;

    private string       addRepoURL   = string.Empty;
    private string       addRepoError = string.Empty;
    private string       searchFilter = string.Empty;
    private RepoSortKind sortKind;

    private RepoManagementItem? editingRepo;
    private string              editingName  = string.Empty;
    private string              editingURL   = string.Empty;
    private string              editingError = string.Empty;
    private RepoManagementItem? removingRepo;
    private string?             pendingModalID;

    /// <summary>
    /// Initializes a new instance of the <see cref="RepoManagerView"/> class.
    /// </summary>
    /// <param name="repos">仓库管理服务。</param>
    public RepoManagerView(RepoManagementService repos)
    {
        this.repos                 =  repos ?? throw new ArgumentNullException(nameof(repos));
        this.repos.OverviewChanged += this.OnOverviewChanged;
    }

    private enum RepoSortKind
    {
        Default,
        Status,
        Name,
        PluginCount,
        InstalledCount
    }

    /// <inheritdoc/>
    public void Dispose() => this.repos.OverviewChanged -= this.OnOverviewChanged;

    /// <summary>
    /// 重置视图状态，打开安装器时调用。
    /// </summary>
    public void Reset()
    {
        this.overviewDirty = true;
        this.addRepoError  = string.Empty;
        this.editingRepo   = null;
        this.removingRepo  = null;
    }

    /// <summary>
    /// 绘制仓库管理页。
    /// </summary>
    public void Draw()
    {
        using var id       = ImRaii.PushId("XlRepoManagerView"u8);
        var       overview = this.GetOverview();

        this.DrawTitle(overview);
        this.DrawAddRepo();
        this.DrawToolbar();
        ImGuiHelpers.ScaledDummy(2f);
        this.DrawFailureNotice(overview);
        this.DrawRepoList(overview);
        this.DrawEditModal();
        this.DrawRemoveModal();
    }

    private static int GetStatusPriority(RepoManagementItem repo) => repo switch
    {
        { IsEnabled: false }                        => 4,
        { State: PluginRepositoryState.Fail }       => 0,
        { State: PluginRepositoryState.InProgress } => 1,
        { State: PluginRepositoryState.Success }    => 2,
        _                                           => 3
    };

    private static (string Text, Vector4 Color) GetStatus(RepoManagementItem repo) => repo switch
    {
        { IsEnabled: false }                        => ("已禁用", InstallerTheme.TextMuted),
        { State: PluginRepositoryState.Fail }       => ("刷新失败", InstallerTheme.Error),
        { State: PluginRepositoryState.InProgress } => ("正在刷新", InstallerTheme.AccentText),
        { State: PluginRepositoryState.Success } =>
            ($"{PluginInstallerFormatting.FormatRelativeTime(repo.LastSuccessfulRefresh)}刷新", InstallerTheme.TextMuted),
        _ => ("等待刷新", InstallerTheme.TextMuted)
    };

    /// <summary>
    /// 绘制单行文本，悬停显示提示，点击复制完整内容。
    /// </summary>
    private static float DrawCopyableText(string text, float x, float y, float maxWidth, Vector4 color, string tooltip, string copyLabel)
    {
        var fitted = InstallerText.Fit(text, maxWidth);
        ImGui.SetCursorScreenPos(new Vector2(x, y));
        ImGui.TextColored(color, fitted.Text ?? string.Empty);

        if (ImGui.IsItemHovered())
        {
            ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
            ImGui.SetTooltip(tooltip);
        }

        if (ImGui.IsItemClicked())
            InstallerClipboard.Copy(text, copyLabel);

        return fitted.Width;
    }

    private static void DrawRepoText(RepoManagementItem repo, float left, float right, float line1Y, float line2Y, ImDrawListPtr drawList)
    {
        var scale    = InstallerTheme.Scale;
        var hasError = repo is { IsEnabled: true, State: PluginRepositoryState.Fail } && !string.IsNullOrWhiteSpace(repo.LastError);
        var (statusText, statusColor) = GetStatus(repo);
        var isPinned = repo.IsPinnedTop || repo.IsPinnedBottom;
        var pinWidth = isPinned ?
                           16f * InstallerTheme.GlyphScale :
                           0f;
        var nameColor = repo.IsEnabled ?
                            InstallerTheme.Text :
                            InstallerTheme.TextSecondary;

        // 未设置名称时第一行就是链接，整行留给它，状态移到第二行，避免同一链接出现两次
        var   hasName = repo.CustomName != null;
        float x;

        if (hasName)
        {
            var name = InstallerText.Fit(repo.DisplayName, (right - left) * 0.6f);
            drawList.AddText(new Vector2(left, line1Y), InstallerTheme.U32(nameColor), name.Text ?? string.Empty);
            x = left + name.Width + (8f * scale);
        }
        else
        {
            var width = DrawCopyableText(repo.URL, left, line1Y, right - left - pinWidth - (8f * scale), nameColor, $"{repo.URL}\n点击复制链接", "仓库链接");
            x = left + width + (8f * scale);
        }

        if (isPinned)
        {
            InstallerWidgets.DrawIcon
            (
                drawList,
                repo.IsPinnedTop ?
                    FontAwesomeIcon.Thumbtack :
                    FontAwesomeIcon.ArrowDown,
                new Vector2(x + (4f * InstallerTheme.GlyphScale), line1Y + (ImGui.GetTextLineHeight() * 0.5f)),
                InstallerTheme.TextMuted,
                0.72f
            );
            x += pinWidth;
        }

        // 刷新失败时第二行显示原因
        if (hasError)
            DrawCopyableText(repo.LastError!, left, line2Y, right - left, InstallerTheme.Error, $"{repo.URL}\n{repo.LastError}\n点击复制错误信息", "错误信息");
        else if (hasName)
            DrawCopyableText(repo.URL, left, line2Y, right - left, InstallerTheme.TextMuted, $"{repo.URL}\n点击复制链接", "仓库链接");

        if (!hasName && hasError)
            return;

        var statusX = hasName ?
                          x :
                          left;
        var statusY = hasName ?
                          line1Y :
                          line2Y;

        if (repo.UpdatablePluginCount > 0)
        {
            var updates = InstallerText.Fit($"{repo.UpdatablePluginCount}个可更新", right - statusX);
            drawList.AddText(new Vector2(statusX, statusY), InstallerTheme.U32(InstallerTheme.AccentText), updates.Text ?? string.Empty);
            statusX += updates.Width + (8f * scale);
        }

        var status = InstallerText.Fit(statusText, right - statusX);
        drawList.AddText(new Vector2(statusX, statusY), InstallerTheme.U32(statusColor), status.Text ?? string.Empty);
    }

    private void OnOverviewChanged() => this.overviewDirty = true;

    private RepoManagementOverview GetOverview()
    {
        var now          = ImGui.GetTime();
        var isRefreshing = this.cachedOverview is { RefreshingRepos: > 0 };

        if (this.cachedOverview == null ||
            this.overviewDirty          ||
            (isRefreshing && now - this.lastFetchTime >= ACTIVE_REFRESH_INTERVAL_SECONDS))
        {
            this.overviewDirty     = false;
            this.cachedOverview    = this.repos.GetOverview();
            this.lastFetchTime     = now;
            this.visibleReposDirty = true;
        }

        return this.cachedOverview;
    }

    private void DrawTitle(RepoManagementOverview overview)
    {
        var start        = ImGui.GetCursorScreenPos();
        var x            = start.X + ImGui.GetContentRegionAvail().X;
        var isRefreshing = overview.RefreshingRepos > 0;
        var refreshLabel = isRefreshing ?
                               $"正在刷新{overview.RefreshingRepos}个" :
                               "全部刷新";

        x -= InstallerWidgets.GetButtonWidth(refreshLabel, FontAwesomeIcon.Sync);
        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = x
            }
        );

        if (InstallerWidgets.Button("##refresh_all", refreshLabel, icon: FontAwesomeIcon.Sync, enabled: !isRefreshing))
        {
            this.repos.RefreshAllRepos();
            this.overviewDirty = true;
        }

        if (overview.MissingPresetRepoCount > 0)
        {
            var restoreLabel = $"补充预置仓库（{overview.MissingPresetRepoCount}）";
            x -= InstallerWidgets.GetButtonWidth(restoreLabel) + (6f * InstallerTheme.Scale);
            ImGui.SetCursorScreenPos
            (
                start with
                {
                    X = x
                }
            );

            if (InstallerWidgets.Button("##restore_presets", restoreLabel, ButtonKind.Ghost))
            {
                this.repos.RestoreMissingPresetRepos();
                this.overviewDirty = true;
            }
        }

        ImGui.SetCursorScreenPos(start);
        var detail = overview.DisabledRepos > 0 ?
                         $"共{overview.TotalRepos}个（{overview.DisabledRepos}个已禁用）" :
                         $"{overview.TotalRepos}";
        InstallerWidgets.PageTitle("插件仓库", detail, x - start.X - (8f * InstallerTheme.Scale));
        ImGuiHelpers.ScaledDummy(2f);
    }

    private void DrawAddRepo()
    {
        const string ADD_LABEL = "添加";
        var          gap       = 6f * InstallerTheme.Scale;
        bool         submit;
        ImGui.SetNextItemWidth(ImGui.GetContentRegionAvail().X - InstallerWidgets.GetButtonWidth(ADD_LABEL) - gap);
        using (InstallerWidgets.PushInputStyle())
        using (InstallerWidgets.PushInputColors())
            submit = ImGui.InputTextWithHint("##add_repo_url", "粘贴插件仓库链接", ref this.addRepoURL, 1024, ImGuiInputTextFlags.EnterReturnsTrue);

        ImGui.SameLine(0f, gap);
        var hasURL = !string.IsNullOrWhiteSpace(this.addRepoURL);
        submit |= InstallerWidgets.Button
        (
            "##add_repo",
            ADD_LABEL,
            hasURL ?
                ButtonKind.Primary :
                ButtonKind.Secondary,
            enabled: hasURL
        );

        if (submit && hasURL)
        {
            var result = this.repos.AddRepo(this.addRepoURL);
            this.addRepoError = result.Success ?
                                    string.Empty :
                                    result.ErrorMessage ?? "添加仓库失败。";

            if (result.Success)
            {
                this.addRepoURL    = string.Empty;
                this.overviewDirty = true;
            }
        }

        if (!string.IsNullOrEmpty(this.addRepoError))
            ImGui.TextColoredWrapped(InstallerTheme.Error, this.addRepoError);
    }

    private void DrawToolbar()
    {
        var gap       = 6f * InstallerTheme.Scale;
        var sortWidth = GetSortSelectorWidth();
        if (InstallerWidgets.SearchBox("##repo_search", "按名称或链接筛选", ref this.searchFilter, ImGui.GetContentRegionAvail().X - sortWidth - gap))
            this.visibleReposDirty = true;

        ImGui.SameLine(0f, gap);
        ImGui.SetNextItemWidth(sortWidth);
        using var padding = InstallerWidgets.PushInputStyle();
        using var colors  = InstallerWidgets.PushInputColors();
        using var combo   = ImRaii.Combo("##repo_sort", Array.Find(SortOptions, option => option.Kind == this.sortKind).Label);
        if (!combo)
            return;

        foreach (var option in SortOptions)
        {
            if (ImGui.Selectable(option.Label, option.Kind == this.sortKind))
            {
                this.sortKind          = option.Kind;
                this.visibleReposDirty = true;
            }
        }
    }

    private static float GetSortSelectorWidth()
    {
        var textWidth = 0f;
        foreach (var option in SortOptions)
            textWidth = MathF.Max(textWidth, ImGui.CalcTextSize(option.Label).X);
        return textWidth + InstallerTheme.ControlHeight + (14f * InstallerTheme.Scale);
    }

    private void DrawFailureNotice(RepoManagementOverview overview)
    {
        if (overview.FailedRepos == 0)
            return;

        if (InstallerWidgets.Notice
            (
                "##failed",
                NoticeTone.Error,
                $"{overview.FailedRepos}个仓库刷新失败，其中的插件信息可能不是最新的。",
                new NoticeAction("全部重试")
            ) ==
            0)
        {
            this.repos.RetryAllFailedRepos();
            this.overviewDirty = true;
        }

        ImGuiHelpers.ScaledDummy(4f);
    }

    private void UpdateVisibleRepos(RepoManagementOverview overview)
    {
        if (!this.visibleReposDirty)
            return;

        this.visibleReposDirty = false;
        this.visibleRepos.Clear();
        var filter = this.searchFilter.Trim();

        foreach (var repo in overview.Repos)
        {
            if (filter.Length == 0                                                    ||
                repo.DisplayName.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                repo.URL.Contains(filter, StringComparison.OrdinalIgnoreCase))
            {
                this.visibleRepos.Add(repo);
            }
        }

        if (this.sortKind == RepoSortKind.Default)
            return;

        this.visibleRepos.Sort
        ((a, b) =>
            {
                var order = this.sortKind switch
                {
                    RepoSortKind.Status         => GetStatusPriority(a).CompareTo(GetStatusPriority(b)),
                    RepoSortKind.PluginCount    => b.AvailablePluginCount.CompareTo(a.AvailablePluginCount),
                    RepoSortKind.InstalledCount => b.InstalledPluginCount.CompareTo(a.InstalledPluginCount),
                    _                           => 0
                };
                return order != 0 ?
                           order :
                           string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase);
            }
        );
    }

    private void DrawRepoList(RepoManagementOverview overview)
    {
        using var list = ImRaii.Child("##repo_list"u8, new Vector2(-1, -1), false);
        if (!list)
            return;

        this.UpdateVisibleRepos(overview);

        if (this.visibleRepos.Count == 0)
        {
            if (overview.TotalRepos == 0)
                InstallerWidgets.EmptyState(FontAwesomeIcon.Database, "尚未添加插件仓库", "在上方粘贴仓库链接，即可浏览其中的插件。");
            else
                InstallerWidgets.EmptyState(FontAwesomeIcon.Search, "没有匹配的仓库", "请更换关键词后重试。");
            return;
        }

        using var spacing = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, Vector2.Zero);
        foreach (var repo in this.visibleRepos)
            this.DrawRepoRow(repo);
    }

    private void DrawRepoRow(RepoManagementItem repo)
    {
        using var id       = ImRaii.PushId(repo.URL);
        var       scale    = InstallerTheme.Scale;
        var       drawList = ImGui.GetWindowDrawList();
        var       min      = ImGui.GetCursorScreenPos();
        var       size     = new Vector2(ImGui.GetContentRegionAvail().X, InstallerTheme.RowHeight);
        var       max      = min + size;
        var       centerY  = MathF.Round(min.Y + (size.Y * 0.5f));
        var       controlY = centerY - (InstallerTheme.ControlHeight * 0.5f);
        var       line1Y   = MathF.Round(centerY - ImGui.GetTextLineHeight() - (1.5f * scale));
        var       line2Y   = MathF.Round(centerY + (2.5f                             * scale));

        if (ImGui.IsWindowHovered(ImGuiHoveredFlags.AllowWhenBlockedByActiveItem) && ImGui.IsMouseHoveringRect(min, max))
            drawList.AddRectFilled(min, max, InstallerTheme.U32(InstallerTheme.RowHover), InstallerTheme.Rounding);

        // 右侧：开关、更多、刷新
        var x = max.X - (10f * scale) - InstallerWidgets.ToggleWidth;
        ImGui.SetCursorScreenPos(new Vector2(x, controlY));

        if (InstallerWidgets.Toggle
            (
                "##enabled",
                repo.IsEnabled,
                tooltip: repo.IsEnabled ?
                             "禁用仓库" :
                             "启用仓库"
            ))
        {
            this.repos.SetRepoEnabled(repo.URL, !repo.IsEnabled);
            this.overviewDirty = true;
        }

        x -= InstallerWidgets.IconButtonSize + (8f * scale);
        ImGui.SetCursorScreenPos(new Vector2(x, controlY));
        this.DrawRepoMenu(repo);

        x -= InstallerWidgets.IconButtonSize + (4f * scale);
        ImGui.SetCursorScreenPos(new Vector2(x, controlY));
        var    isRefreshing = repo.State == PluginRepositoryState.InProgress;
        string refreshTooltip;
        if (!repo.IsEnabled)
            refreshTooltip = "仓库已禁用";
        else if (isRefreshing)
            refreshTooltip = "正在刷新";
        else
            refreshTooltip = "刷新";

        if (InstallerWidgets.IconButton
            (
                "##refresh",
                FontAwesomeIcon.Sync,
                refreshTooltip,
                enabled: repo.IsEnabled && !isRefreshing
            ))
        {
            this.repos.RefreshSingleRepo(repo.URL);
            this.overviewDirty = true;
        }

        // 数量：右对齐成一列，便于上下比较；行过窄时隐藏以保证仓库名可读
        var textLeft   = min.X + (12f * scale);
        var statsRight = x     - (14f * scale);
        var statsWidth = 0f;

        if (repo.IsEnabled)
        {
            var total = $"{repo.AvailablePluginCount}个插件";
            var installed = repo.InstalledPluginCount > 0 ?
                                $"安装{repo.InstalledPluginCount}个，启用{repo.EnabledPluginCount}个" :
                                "未安装";
            var totalWidth     = ImGui.CalcTextSize(total).X;
            var installedWidth = ImGui.CalcTextSize(installed).X;
            var candidateWidth = MathF.Max(130f * scale, MathF.Max(totalWidth, installedWidth) + (12f * scale));

            if (statsRight - candidateWidth - (10f * scale) - textLeft >= 180f * scale)
            {
                statsWidth = candidateWidth;
                drawList.AddText(new Vector2(statsRight - totalWidth,     line1Y), InstallerTheme.U32(InstallerTheme.TextSecondary), total);
                drawList.AddText(new Vector2(statsRight - installedWidth, line2Y), InstallerTheme.U32(InstallerTheme.TextMuted),     installed);
            }
        }

        DrawRepoText(repo, textLeft, statsRight - statsWidth - (10f * scale), line1Y, line2Y, drawList);

        ImGui.SetCursorScreenPos(min);
        ImGui.Dummy(size);
    }

    private void DrawRepoMenu(RepoManagementItem repo)
    {
        const string POPUP_ID = "##repo_menu";
        if (InstallerWidgets.IconButton("##more", FontAwesomeIcon.EllipsisH, "更多操作"))
            ImGui.OpenPopup(POPUP_ID);

        using var style = InstallerWidgets.PushMenuStyle();
        using var popup = ImRaii.Popup(POPUP_ID);
        if (!popup)
            return;

        if (ImGui.MenuItem("复制链接"))
            InstallerClipboard.Copy(repo.URL, "仓库链接");

        if (ImGui.MenuItem("编辑名称与链接……"))
        {
            this.editingRepo    = repo;
            this.editingName    = repo.CustomName ?? string.Empty;
            this.editingURL     = repo.URL;
            this.editingError   = string.Empty;
            this.pendingModalID = EDIT_MODAL_ID;
        }

        ImGui.Separator();
        if (ImGui.MenuItem("在列表中置顶", repo.IsPinnedTop))
            this.SetPin
            (
                repo,
                repo.IsPinnedTop ?
                    RepoPinMode.None :
                    RepoPinMode.Top
            );
        if (ImGui.MenuItem("在列表中置底", repo.IsPinnedBottom))
            this.SetPin
            (
                repo,
                repo.IsPinnedBottom ?
                    RepoPinMode.None :
                    RepoPinMode.Bottom
            );

        ImGui.Separator();

        using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.Error))
        {
            if (ImGui.MenuItem("删除仓库……"))
            {
                this.removingRepo   = repo;
                this.pendingModalID = REMOVE_MODAL_ID;
            }
        }
    }

    private void SetPin(RepoManagementItem repo, RepoPinMode mode)
    {
        this.repos.SetRepoPin(repo.URL, mode);
        this.overviewDirty = true;
    }

    /// <summary>
    /// 弹窗须在页面层级打开，不能在触发它的菜单内打开，否则会随菜单一起关闭。
    /// </summary>
    private void OpenPendingModal(string modalID)
    {
        if (this.pendingModalID != modalID)
            return;

        this.pendingModalID = null;
        ImGui.OpenPopup(modalID);
    }

    private void DrawEditModal()
    {
        this.OpenPendingModal(EDIT_MODAL_ID);
        if (this.editingRepo is not { } repo)
            return;

        var       open  = true;
        using var modal = ImRaii.PopupModal(EDIT_MODAL_ID, ref open, ImGuiWindowFlags.AlwaysAutoResize);
        if (!modal)
            return;

        var  width = 460f * InstallerTheme.Scale;
        bool submit;

        using (InstallerWidgets.PushInputStyle())
        using (InstallerWidgets.PushInputColors())
        {
            ImGui.TextUnformatted("名称");
            ImGui.SetNextItemWidth(width);
            submit = ImGui.InputTextWithHint("##edit_name", "留空则直接显示链接", ref this.editingName, 128, ImGuiInputTextFlags.EnterReturnsTrue);

            ImGui.TextUnformatted("链接");
            ImGui.SetNextItemWidth(width);
            submit |= ImGui.InputText("##edit_url", ref this.editingURL, 1024, ImGuiInputTextFlags.EnterReturnsTrue);
        }

        var newURL     = this.editingURL.Trim();
        var urlChanged = !string.Equals(repo.URL.Trim(), newURL, StringComparison.OrdinalIgnoreCase);
        var migrate    = urlChanged && repo.InstalledPluginCount > 0;

        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
        if (migrate)
            ImGui.TextColored(InstallerTheme.Warning, $"保存后，此仓库的{repo.InstalledPluginCount}个已安装插件将改从新链接获取更新。");
        if (!string.IsNullOrEmpty(this.editingError))
            ImGui.TextColored(InstallerTheme.Error, this.editingError);
        ImGui.PopTextWrapPos();

        var canSave = newURL.Length > 0;
        submit &= canSave;
        submit |= InstallerWidgets.ModalFooter("保存", ButtonKind.Primary, out var cancelled, canSave);

        if (submit)
        {
            var result = this.repos.UpdateRepo(repo.URL, newURL, this.editingName, migrateInstalledPlugins: migrate);

            if (!result.Success)
            {
                this.editingError = result.ErrorMessage ?? "修改仓库失败。";
                return;
            }

            this.overviewDirty = true;
        }

        if (submit || cancelled)
        {
            this.editingRepo = null;
            ImGui.CloseCurrentPopup();
        }
    }

    private void DrawRemoveModal()
    {
        this.OpenPendingModal(REMOVE_MODAL_ID);
        if (this.removingRepo is not { } repo)
            return;

        var       open  = true;
        using var modal = ImRaii.PopupModal(REMOVE_MODAL_ID, ref open, ImGuiWindowFlags.AlwaysAutoResize);
        if (!modal)
            return;

        var width = 380f * InstallerTheme.Scale;
        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
        ImGui.TextUnformatted($"即将从列表中删除“{repo.DisplayName}”。");
        if (repo.InstalledPluginCount > 0)
            ImGui.TextColored(InstallerTheme.Warning, $"此仓库中已安装的{repo.InstalledPluginCount}个插件会保留，但不再接收更新。");
        ImGui.PopTextWrapPos();
        ImGui.Dummy(new Vector2(width, 1f));

        var confirmed = InstallerWidgets.ModalFooter("删除仓库", ButtonKind.Danger, out var cancelled);

        if (confirmed)
        {
            this.repos.RemoveRepo(repo.URL);
            this.overviewDirty = true;
        }

        if (confirmed || cancelled)
        {
            this.removingRepo = null;
            ImGui.CloseCurrentPopup();
        }
    }

    #region 常量

    private const double ACTIVE_REFRESH_INTERVAL_SECONDS = 0.25;
    private const string EDIT_MODAL_ID                   = "编辑仓库###XlRepoEditModal";
    private const string REMOVE_MODAL_ID                 = "删除仓库###XlRepoRemoveModal";

    private static readonly (string Label, RepoSortKind Kind)[] SortOptions =
    [
        ("默认顺序", RepoSortKind.Default),
        ("状态", RepoSortKind.Status),
        ("名称", RepoSortKind.Name),
        ("插件数量", RepoSortKind.PluginCount),
        ("已安装数量", RepoSortKind.InstalledCount)
    ];

    #endregion
}
