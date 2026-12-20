using System.Linq;
using System.Numerics;

using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Components;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件安装器内嵌的仓库管理视图（只经由 <see cref="PluginInstallerBackend"/> 读写）。
/// </summary>
internal sealed class RepoManagerView : IDisposable
{
    private const double ActiveRefreshIntervalSeconds = 0.25;
    private const ImGuiTableFlags TableFlags = ImGuiTableFlags.RowBg |
                                               ImGuiTableFlags.BordersInnerH |
                                               ImGuiTableFlags.SizingFixedFit |
                                               ImGuiTableFlags.Sortable |
                                               ImGuiTableFlags.SortTristate |
                                               ImGuiTableFlags.ScrollY;

    private readonly PluginInstallerBackend backend;

    private RepoManagementOverviewDto? cachedOverview;
    private double lastFetchTime = double.NegativeInfinity;
    private volatile bool overviewDirty = true;

    private string addRepoUrl = string.Empty;
    private string addRepoError = string.Empty;
    private string searchFilter = string.Empty;

    private string? editingRepoUrl;
    private string editingRepoNewUrl = string.Empty;
    private string editingRepoError = string.Empty;

    private string? pendingMigrateOldUrl;
    private string? pendingMigrateNewUrl;
    private int pendingMigrateCount;
    private bool openMigrateConfirmNextFrame;

    /// <summary>
    /// Initializes a new instance of the <see cref="RepoManagerView"/> class.
    /// </summary>
    /// <param name="backend">插件安装器后端协调器。</param>
    public RepoManagerView(PluginInstallerBackend backend)
    {
        this.backend = backend ?? throw new ArgumentNullException(nameof(backend));
        this.backend.StateChanged += this.OnBackendStateChanged;
    }

    /// <summary>
    /// 取消订阅后端状态变更事件。
    /// </summary>
    public void Dispose()
    {
        this.backend.StateChanged -= this.OnBackendStateChanged;
    }

    /// <summary>
    /// 重置缓存标记与临时错误文案。
    /// </summary>
    public void Reset()
    {
        this.overviewDirty = true;
        this.addRepoError = string.Empty;
        this.editingRepoError = string.Empty;
    }

    /// <summary>
    /// 绘制仓库管理视图。
    /// </summary>
    public void Draw()
    {
        var overview = this.GetOverview();
        var scale = ImGuiHelpers.GlobalScale;

        using var id = ImRaii.PushId("XlRepoManagerView"u8);

        this.DrawSummaryBar(overview, scale);
        ImGuiHelpers.ScaledDummy(4f);
        this.DrawActionBar(overview, scale);
        ImGuiHelpers.ScaledDummy(4f);
        this.DrawRepoList(overview, scale);
        this.DrawMigrateUrlConfirmModal();
    }

    private static (Vector4 Color, string Tooltip) GetRepoStateIndicator(RepoManagementItemDto repo)
    {
        var (color, label) = !repo.IsEnabled
            ? (ImGuiColors.DalamudGrey, "已禁用")
            : repo.State switch
            {
                PluginRepositoryState.Success    => (ImGuiColors.HealerGreen, "已就绪"),
                PluginRepositoryState.InProgress => (ImGuiColors.DalamudYellow, "刷新中"),
                PluginRepositoryState.Fail       => (ImGuiColors.DalamudRed, "刷新失败"),
                _                                => (ImGuiColors.DalamudGrey2, "待刷新"),
            };

        var tooltip = repo.LastSuccessfulRefresh.HasValue
            ? $"{label}\n上次刷新：{PluginInstallerFormatting.FormatRelativeTime(repo.LastSuccessfulRefresh)}"
            : label;

        return (color, tooltip);
    }

    private static int GetRepoSortPriority(RepoManagementItemDto repo)
    {
        if (!repo.IsEnabled)
            return 4;

        return repo.State switch
        {
            PluginRepositoryState.Fail       => 0,
            PluginRepositoryState.InProgress => 1,
            PluginRepositoryState.Success    => 2,
            _                                => 3,
        };
    }

    private static void DrawCountCell(int value, Vector4? nonZeroColor = null)
    {
        ImGui.TableNextColumn();
        var text = value.ToString();
        var textWidth = ImGui.CalcTextSize(text).X;
        var offsetX = MathF.Max(0f, (ImGui.GetContentRegionAvail().X - textWidth) * 0.5f);
        ImGui.SetCursorPosX(ImGui.GetCursorPosX() + offsetX);

        if (value == 0)
        {
            using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
                ImGui.TextUnformatted(text);
        }
        else if (nonZeroColor is { } color)
        {
            using (ImRaii.PushColor(ImGuiCol.Text, color))
                ImGui.TextUnformatted(text);
        }
        else
        {
            ImGui.TextUnformatted(text);
        }
    }

    private static void DrawStatusBadge(string text, Vector4 color)
    {
        ImGui.SameLine(0, 6f * ImGuiHelpers.GlobalScale);
        using (ImRaii.PushColor(ImGuiCol.Text, color))
            ImGui.TextUnformatted($"[{text}]");
    }

    private void OnBackendStateChanged()
    {
        this.overviewDirty = true;
    }

    private RepoManagementOverviewDto GetOverview()
    {
        var now = ImGui.GetTime();
        var isRefreshing = this.cachedOverview is { RefreshingRepos: > 0 };
        var needRefresh = this.cachedOverview == null
                          || this.overviewDirty
                          || (isRefreshing && (now - this.lastFetchTime) >= ActiveRefreshIntervalSeconds);

        if (needRefresh)
        {
            this.overviewDirty = false;
            this.cachedOverview = this.backend.GetRepoManagementOverview();
            this.lastFetchTime = now;
        }

        return this.cachedOverview!;
    }

    private void DrawSummaryBar(RepoManagementOverviewDto overview, float scale)
    {
        var height = (ImGui.GetTextLineHeightWithSpacing() * 2f) + (14f * scale);
        using var bg = ImRaii.PushColor(ImGuiCol.ChildBg, ImGuiColors.InfoBackground with { W = 0.18f });
        using var card = ImRaii.Child("##RepoOverviewBar"u8, new Vector2(-1, height), true, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse);

        if (!card)
            return;

        ImGui.SetCursorPosY(ImGui.GetCursorPosY() + (2f * scale));
        ImGui.Text($"共 {overview.TotalRepos} 个仓库（启用 {overview.EnabledRepos} · 禁用 {overview.DisabledRepos} · 失败 {overview.FailedRepos}）");

        if (overview.RefreshingRepos > 0)
        {
            ImGui.SameLine(0, 12f * scale);
            ImGui.TextColored(ImGuiColors.DalamudYellow, $"刷新中：{overview.RefreshingRepos}");
        }

        ImGui.TextColored(
            ImGuiColors.DalamudGrey2,
            $"可用插件 {overview.TotalAvailablePlugins} · 已安装 {overview.TotalInstalledFromRepos} · 已启用 {overview.TotalEnabledFromRepos} · 可更新 {overview.TotalUpdatablePlugins}");
    }

    private void DrawActionBar(RepoManagementOverviewDto overview, float scale)
    {
        // 第一行：添加仓库
        var addButtonWidth = ImGuiComponents.GetIconButtonWithTextWidth(FontAwesomeIcon.Plus, "添加");
        var inputWidth = MathF.Max(120f * scale, ImGui.GetContentRegionAvail().X - addButtonWidth - ImGui.GetStyle().ItemSpacing.X);
        ImGui.SetNextItemWidth(inputWidth);
        var submitAdd = ImGui.InputTextWithHint(
            "##AddRepoUrlInput"u8,
            "输入插件仓库链接",
            ref this.addRepoUrl,
            1024,
            ImGuiInputTextFlags.EnterReturnsTrue);

        ImGui.SameLine();
        if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Plus, "添加"))
            submitAdd = true;

        if (submitAdd)
        {
            var result = this.backend.AddRepo(this.addRepoUrl);
            if (result.Success)
            {
                this.addRepoUrl = string.Empty;
                this.addRepoError = string.Empty;
                this.overviewDirty = true;
            }
            else
            {
                this.addRepoError = result.ErrorMessage ?? "添加仓库失败";
            }
        }

        if (!string.IsNullOrEmpty(this.addRepoError))
            ImGui.TextColoredWrapped(ImGuiColors.DalamudRed, this.addRepoError);

        ImGuiHelpers.ScaledDummy(2f);

        // 第二行：搜索 + 批量操作
        var refreshAllWidth = ImGuiComponents.GetIconButtonWithTextWidth(FontAwesomeIcon.Sync, "全部刷新");
        var retryText = $"重试失败 ({overview.FailedRepos})";
        var retryWidth = ImGuiComponents.GetIconButtonWithTextWidth(FontAwesomeIcon.Redo, retryText);
        var restoreText = $"补充预置仓库 ({overview.MissingPresetRepoCount})";
        var restoreWidth = overview.MissingPresetRepoCount > 0
            ? ImGuiComponents.GetIconButtonWithTextWidth(FontAwesomeIcon.PlusCircle, restoreText) + ImGui.GetStyle().ItemSpacing.X
            : 0f;

        var rightButtonsTotalWidth = refreshAllWidth + retryWidth + restoreWidth + (ImGui.GetStyle().ItemSpacing.X * 2f);
        var searchWidth = MathF.Max(120f * scale, ImGui.GetContentRegionAvail().X - rightButtonsTotalWidth);

        ImGui.SetNextItemWidth(searchWidth);
        ImGui.InputTextWithHint("##RepoSearchFilter"u8, "按名称或链接筛选仓库", ref this.searchFilter, 256);

        ImGui.SameLine();
        if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Sync, "全部刷新"))
        {
            this.backend.RefreshAllRepos();
            this.overviewDirty = true;
        }

        ImGui.SameLine();
        using (ImRaii.Disabled(overview.FailedRepos == 0))
        {
            if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Redo, retryText))
            {
                this.backend.RetryAllFailedRepos();
                this.overviewDirty = true;
            }
        }

        if (overview.MissingPresetRepoCount > 0)
        {
            ImGui.SameLine();
            if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.PlusCircle, restoreText))
            {
                this.backend.RestoreMissingPresetRepos();
                this.overviewDirty = true;
            }
        }
    }

    private void DrawRepoList(RepoManagementOverviewDto overview, float scale)
    {
        var filter = this.searchFilter.Trim();
        var filteredRepos = filter.Length == 0
            ? overview.Repos
            : overview.Repos
                      .Where(r => r.DisplayName.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                                  r.Url.Contains(filter, StringComparison.OrdinalIgnoreCase))
                      .ToList();

        if (filteredRepos.Count == 0)
        {
            ImGuiHelpers.ScaledDummy(24f);
            using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
            {
                ImGuiHelpers.CenteredText(overview.TotalRepos == 0 ? "尚未配置任何插件仓库" : "没有匹配的仓库");
            }

            return;
        }

        string? repoUrlToRemove = null;
        string? repoUrlToToggle = null;
        var toggleTargetState = false;
        string? repoUrlToRefresh = null;
        (string Url, RepoPinMode Mode)? repoPinChange = null;

        using var table = ImRaii.Table(
            "##RepoManagerTable"u8,
            7,
            TableFlags,
            ImGui.GetContentRegionAvail());

        if (!table)
            return;

        ImGui.TableSetupScrollFreeze(0, 1);

        ImGui.TableSetupColumn("##status"u8, ImGuiTableColumnFlags.WidthFixed, 26f * scale);
        ImGui.TableSetupColumn("仓库"u8, ImGuiTableColumnFlags.WidthStretch);
        ImGui.TableSetupColumn("插件数"u8, ImGuiTableColumnFlags.WidthFixed | ImGuiTableColumnFlags.PreferSortDescending, 58f * scale);
        ImGui.TableSetupColumn("已安装"u8, ImGuiTableColumnFlags.WidthFixed | ImGuiTableColumnFlags.PreferSortDescending, 58f * scale);
        ImGui.TableSetupColumn("已启用"u8, ImGuiTableColumnFlags.WidthFixed | ImGuiTableColumnFlags.PreferSortDescending, 58f * scale);
        ImGui.TableSetupColumn("启用"u8, ImGuiTableColumnFlags.WidthFixed | ImGuiTableColumnFlags.PreferSortDescending, 46f * scale);
        ImGui.TableSetupColumn("操作"u8, ImGuiTableColumnFlags.WidthFixed | ImGuiTableColumnFlags.NoSort, 74f * scale);

        ImGui.TableHeadersRow();

        var sortSpecs = ImGui.TableGetSortSpecs();
        if (sortSpecs.SpecsCount != 0 && sortSpecs.Specs.SortDirection != ImGuiSortDirection.None)
        {
            var spec = sortSpecs.Specs;
            var ascending = spec.SortDirection == ImGuiSortDirection.Ascending;
            var sorted = spec.ColumnIndex switch
            {
                0 => ascending
                         ? filteredRepos.OrderBy(GetRepoSortPriority).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)
                         : filteredRepos.OrderByDescending(GetRepoSortPriority).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase),
                1 => ascending
                         ? filteredRepos.OrderBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)
                         : filteredRepos.OrderByDescending(r => r.DisplayName, StringComparer.OrdinalIgnoreCase),
                2 => ascending
                         ? filteredRepos.OrderBy(r => r.AvailablePluginCount).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)
                         : filteredRepos.OrderByDescending(r => r.AvailablePluginCount).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase),
                3 => ascending
                         ? filteredRepos.OrderBy(r => r.InstalledPluginCount).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)
                         : filteredRepos.OrderByDescending(r => r.InstalledPluginCount).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase),
                4 => ascending
                         ? filteredRepos.OrderBy(r => r.EnabledPluginCount).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)
                         : filteredRepos.OrderByDescending(r => r.EnabledPluginCount).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase),
                5 => ascending
                         ? filteredRepos.OrderBy(r => r.IsEnabled).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)
                         : filteredRepos.OrderByDescending(r => r.IsEnabled).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase),
                _ => null,
            };

            if (sorted != null)
                filteredRepos = sorted.ToList();
        }

        if (sortSpecs.SpecsDirty)
            sortSpecs.SpecsDirty = false;

        foreach (var repo in filteredRepos)
        {
            ImGui.TableNextRow();
            using var rowId = ImRaii.PushId(repo.Url);

            // 状态点列
            ImGui.TableNextColumn();
            var (dotColor, dotTooltip) = GetRepoStateIndicator(repo);
            var cellPos = ImGui.GetCursorScreenPos();
            var dotRadius = 5f * scale;
            var dotCenter = new Vector2(cellPos.X + (ImGui.GetColumnWidth() * 0.5f), cellPos.Y + (ImGui.GetTextLineHeight() * 0.65f));
            ImGui.GetWindowDrawList().AddCircleFilled(dotCenter, dotRadius, ImGui.ColorConvertFloat4ToU32(dotColor));
            ImGui.Dummy(new Vector2(ImGui.GetColumnWidth(), ImGui.GetTextLineHeight() * 1.3f));
            if (ImGui.IsItemHovered())
                ImGui.SetTooltip(dotTooltip);

            // 仓库信息列
            ImGui.TableNextColumn();
            ImGui.TextUnformatted(repo.DisplayName);

            if (repo.IsPinnedTop)
                DrawStatusBadge("置顶", ImGuiColors.TankBlue);
            else if (repo.IsPinnedBottom)
                DrawStatusBadge("置底", ImGuiColors.DalamudGrey2);

            if (repo.IsPreset)
                DrawStatusBadge("预置", ImGuiColors.DalamudGrey);

            if (repo.UpdatablePluginCount > 0)
                DrawStatusBadge($"可更新 {repo.UpdatablePluginCount}", ImGuiColors.TankBlue);

            if (string.Equals(this.editingRepoUrl, repo.Url, StringComparison.OrdinalIgnoreCase))
            {
                this.DrawInlineUrlEditor(repo, scale);
            }
            else
            {
                using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey2))
                {
                    var displayUrl = PluginInstallerFormatting.ExtractFirstLine(repo.Url, 120);
                    ImGui.TextUnformatted(displayUrl);
                }

                if (ImGui.IsItemHovered())
                {
                    ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                    ImGui.SetTooltip($"{repo.Url}\n点击复制仓库链接");
                }

                if (ImGui.IsItemClicked())
                    InstallerClipboard.Copy(repo.Url, "仓库链接");
            }

            if (repo.IsEnabled && repo.State == PluginRepositoryState.Fail && !string.IsNullOrWhiteSpace(repo.LastError))
            {
                var errorSummary = PluginInstallerFormatting.ExtractFirstLine(repo.LastError, 100);
                using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudRed))
                    ImGui.TextUnformatted(errorSummary);

                if (ImGui.IsItemHovered())
                {
                    ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                    ImGui.SetTooltip($"{repo.LastError}\n点击复制错误信息");
                }

                if (ImGui.IsItemClicked())
                    InstallerClipboard.Copy(repo.LastError, "错误信息");
            }

            ImGuiHelpers.ScaledDummy(2f);

            // 数值列
            DrawCountCell(repo.AvailablePluginCount);
            DrawCountCell(repo.InstalledPluginCount);
            DrawCountCell(repo.EnabledPluginCount, ImGuiColors.HealerGreen);

            // 启用复选框列
            ImGui.TableNextColumn();
            var enabled = repo.IsEnabled;
            var checkOffset = MathF.Max(0f, (ImGui.GetContentRegionAvail().X - ImGui.GetFrameHeight()) * 0.5f);
            ImGui.SetCursorPosX(ImGui.GetCursorPosX() + checkOffset);
            if (ImGui.Checkbox("##repoEnabledCheck"u8, ref enabled))
            {
                repoUrlToToggle = repo.Url;
                toggleTargetState = enabled;
            }

            // 操作列
            ImGui.TableNextColumn();
            using (ImRaii.Disabled(!repo.IsEnabled))
            {
                var isFailed = repo.State == PluginRepositoryState.Fail;
                var refreshIcon = isFailed ? FontAwesomeIcon.Redo : FontAwesomeIcon.Sync;
                if (ImGuiComponents.IconButton("##repoRefreshBtn", refreshIcon))
                    repoUrlToRefresh = repo.Url;

                if (ImGui.IsItemHovered(ImGuiHoveredFlags.AllowWhenDisabled))
                    ImGui.SetTooltip(!repo.IsEnabled ? "仓库已禁用" : isFailed ? "重试刷新" : "刷新仓库");
            }

            ImGui.SameLine(0, 4f * scale);
            const string popupId = "##RepoRowMorePopup";
            if (ImGuiComponents.IconButton("##repoMoreBtn", FontAwesomeIcon.EllipsisH))
                ImGui.OpenPopup(popupId);

            if (ImGui.IsItemHovered())
                ImGui.SetTooltip("更多操作");

            using var popup = ImRaii.Popup(popupId);
            if (popup)
            {
                if (!repo.IsPinnedTop && ImGui.MenuItem("置顶分组"))
                    repoPinChange = (repo.Url, RepoPinMode.Top);

                if (!repo.IsPinnedBottom && ImGui.MenuItem("置底分组"))
                    repoPinChange = (repo.Url, RepoPinMode.Bottom);

                if ((repo.IsPinnedTop || repo.IsPinnedBottom) && ImGui.MenuItem("取消置顶置底"))
                    repoPinChange = (repo.Url, RepoPinMode.None);

                ImGui.Separator();

                if (ImGui.MenuItem("编辑链接"))
                {
                    this.editingRepoUrl = repo.Url;
                    this.editingRepoNewUrl = repo.Url;
                    this.editingRepoError = string.Empty;
                }

                if (ImGui.MenuItem("复制链接"))
                    InstallerClipboard.Copy(repo.Url, "仓库链接");

                ImGui.Separator();

                using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudRed))
                {
                    if (ImGui.MenuItem("删除仓库"))
                        repoUrlToRemove = repo.Url;
                }
            }
        }

        if (repoUrlToToggle != null)
        {
            this.backend.SetRepoEnabled(repoUrlToToggle, toggleTargetState);
            this.overviewDirty = true;
        }

        if (repoUrlToRefresh != null)
        {
            this.backend.RefreshSingleRepo(repoUrlToRefresh);
            this.overviewDirty = true;
        }

        if (repoPinChange is { } pin)
        {
            this.backend.SetRepoPin(pin.Url, pin.Mode);
            this.overviewDirty = true;
        }

        if (repoUrlToRemove != null)
        {
            if (string.Equals(this.editingRepoUrl, repoUrlToRemove, StringComparison.OrdinalIgnoreCase))
                this.CancelInlineEdit();

            this.backend.RemoveRepo(repoUrlToRemove);
            this.overviewDirty = true;
        }
    }

    private void DrawInlineUrlEditor(RepoManagementItemDto repo, float scale)
    {
        var saveWidth = ImGui.CalcTextSize("保存").X + (ImGui.GetStyle().FramePadding.X * 2f);
        var cancelWidth = ImGui.CalcTextSize("取消").X + (ImGui.GetStyle().FramePadding.X * 2f);
        var inputWidth = MathF.Max(100f * scale, ImGui.GetContentRegionAvail().X - saveWidth - cancelWidth - (ImGui.GetStyle().ItemSpacing.X * 2f));

        ImGui.SetNextItemWidth(inputWidth);
        var submit = ImGui.InputText("##editRepoUrlInput"u8, ref this.editingRepoNewUrl, 1024, ImGuiInputTextFlags.EnterReturnsTrue);

        ImGui.SameLine();
        if (ImGui.Button("保存##saveRepoUrl"u8))
            submit = true;

        ImGui.SameLine();
        if (ImGui.Button("取消##cancelRepoUrl"u8))
        {
            this.CancelInlineEdit();
            return;
        }

        if (submit)
        {
            var trimmedNew = this.editingRepoNewUrl.Trim();
            var urlChanged = !string.Equals(repo.Url.Trim(), trimmedNew, StringComparison.OrdinalIgnoreCase);
            if (urlChanged && repo.InstalledPluginCount > 0 && trimmedNew.Length > 0)
            {
                this.pendingMigrateOldUrl = repo.Url;
                this.pendingMigrateNewUrl = trimmedNew;
                this.pendingMigrateCount = repo.InstalledPluginCount;
                this.openMigrateConfirmNextFrame = true;
            }
            else
            {
                var result = this.backend.UpdateRepoUrl(repo.Url, this.editingRepoNewUrl);
                if (result.Success)
                {
                    this.CancelInlineEdit();
                    this.overviewDirty = true;
                }
                else
                {
                    this.editingRepoError = result.ErrorMessage ?? "修改仓库链接失败";
                }
            }
        }

        if (!string.IsNullOrEmpty(this.editingRepoError))
            ImGui.TextColoredWrapped(ImGuiColors.DalamudRed, this.editingRepoError);
    }

    private void DrawMigrateUrlConfirmModal()
    {
        const string popupId = "确认修改仓库地址##RepoUrlMigrateConfirm";
        if (this.openMigrateConfirmNextFrame)
        {
            this.openMigrateConfirmNextFrame = false;
            ImGui.OpenPopup(popupId);
        }

        var isOpen = true;
        using var popup = ImRaii.PopupModal(popupId, ref isOpen, ImGuiWindowFlags.AlwaysAutoResize);
        if (!popup)
            return;

        ImGui.TextUnformatted($"此仓库已有 {this.pendingMigrateCount} 个已安装插件。");
        ImGui.TextUnformatted("修改地址后，这些插件将从新地址获取更新。");
        ImGuiHelpers.ScaledDummy(6f);

        if (ImGui.Button("取消##cancelMigrateUrl"u8))
        {
            this.pendingMigrateOldUrl = null;
            this.pendingMigrateNewUrl = null;
            this.pendingMigrateCount = 0;
            ImGui.CloseCurrentPopup();
        }

        ImGui.SameLine();
        if (ImGui.Button("确认修改##confirmMigrateUrl"u8))
        {
            var oldUrl = this.pendingMigrateOldUrl ?? string.Empty;
            var newUrl = this.pendingMigrateNewUrl ?? string.Empty;
            this.pendingMigrateOldUrl = null;
            this.pendingMigrateNewUrl = null;
            this.pendingMigrateCount = 0;

            var result = this.backend.UpdateRepoUrl(oldUrl, newUrl, migrateInstalledPlugins: true);
            if (result.Success)
            {
                this.CancelInlineEdit();
                this.overviewDirty = true;
            }
            else
            {
                this.editingRepoError = result.ErrorMessage ?? "修改仓库链接失败";
            }

            ImGui.CloseCurrentPopup();
        }
    }

    private void CancelInlineEdit()
    {
        this.editingRepoUrl = null;
        this.editingRepoNewUrl = string.Empty;
        this.editingRepoError = string.Empty;
    }
}
