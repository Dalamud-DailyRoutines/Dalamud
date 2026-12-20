using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Threading;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Components;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Views;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Interface.Windowing;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller;

/// <summary>
/// 插件安装器。
/// </summary>
internal partial class PluginInstallerWindow : Window, IDisposable
{
    private const float SidebarWidth = 168f;
    private const float NarrowLayoutBreakpoint = 920f;

    private static readonly ModuleLog Log = ModuleLog.Create<PluginInstallerWindow>();

    private static readonly (string Label, PluginSortKind Kind)[] SortOptions =
    [
        ("名称", PluginSortKind.Alphabetical),
        ("下载次数", PluginSortKind.DownloadCount),
        ("最近更新", PluginSortKind.LastUpdate),
        ("新插件优先", PluginSortKind.NewOrNot),
        ("启用状态", PluginSortKind.EnabledDisabled),
        ("在合集中", PluginSortKind.ProfileOrNot),
    ];

    private readonly PluginImageCache imageCache;
    private readonly DalamudConfiguration configuration;
    private readonly PluginInstallerBackend backend;
    private readonly InstallerModalsView modalsView;
    private readonly PluginListView listView;
    private readonly PluginDetailPane detailPane;
    private readonly OperationBarView operationBarView;
    private readonly ProfileManagerWidget profileManagerWidget;
    private readonly DateTime timeLoaded;

    private readonly Dictionary<string, PluginOperationSnapshot> operationsByPluginKey = new(StringComparer.Ordinal);
    private readonly HashSet<string> busyLockKeys = new(StringComparer.Ordinal);
    private readonly HashSet<PluginCategoryManager.CategoryKind> highlightedCategories = [];
    private readonly HashSet<string> retryingRepoUrls = new(StringComparer.OrdinalIgnoreCase);

    private PluginCategoryManager.GroupKind currentGroupKind = PluginCategoryManager.GroupKind.Available;
    private PluginCategoryManager.CategoryKind currentCategoryKind = PluginCategoryManager.CategoryKind.All;
    private string searchText = string.Empty;
    private bool isSearchTextPrefilled;
    private PluginSortKind sortKind = PluginSortKind.Alphabetical;
    private bool showInstalledPlugins = true;
    private bool showUnsupportedPlugins;
    private string? selectedPluginKey;
    private bool narrowShowingDetail;

    private int selectionResolveDirty;
    private int operationsDirty = 1;
    private IReadOnlyList<PluginOperationSnapshot> cachedOperations = [];
    private IReadOnlyList<PluginCategoryManager.CategoryKind>? lastHighlightedRef;
    private bool disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginInstallerWindow"/> class.
    /// </summary>
    /// <param name="imageCache">An instance of <see cref="PluginImageCache"/> class.</param>
    /// <param name="configuration">An instance of <see cref="DalamudConfiguration"/>.</param>
    public PluginInstallerWindow(
        PluginImageCache imageCache,
        DalamudConfiguration configuration)
        : base("插件安装器###XlPluginInstaller", ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse)
    {
        this.IsOpen = true;
        this.imageCache = imageCache;
        this.configuration = configuration;

        this.Size = new Vector2(1060, 640);
        this.SizeCondition = ImGuiCond.FirstUseEver;
        this.SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2(640, 480),
        };

        this.backend = new PluginInstallerBackend(configuration);
        this.backend.StateChanged += this.OnBackendStateChanged;
        this.backend.OperationsChanged += this.OnBackendOperationsChanged;

        this.modalsView = new InstallerModalsView(this.WindowName, this.backend);
        this.listView = new PluginListView(this.backend, this.imageCache, this.configuration, this.modalsView);
        this.detailPane = new PluginDetailPane(this.backend, this.imageCache, this.configuration, this.modalsView);
        this.operationBarView = new OperationBarView(this.backend, this.configuration, this.modalsView);
        this.profileManagerWidget = new ProfileManagerWidget(this.backend, this.modalsView.ShowError);

        this.timeLoaded = DateTime.Now;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.backend.StateChanged -= this.OnBackendStateChanged;
        this.backend.OperationsChanged -= this.OnBackendOperationsChanged;
        this.DisposeImageTester();
        this.modalsView.Dispose();
        this.backend.Dispose();
    }

    /// <summary>
    /// Open to the installer to the page specified by <paramref name="kind"/>.
    /// </summary>
    /// <param name="kind">The page of the installer to open.</param>
    public void OpenTo(PluginInstallerOpenKind kind)
    {
        this.IsOpen = true;
        this.SetOpenPage(kind);
    }

    /// <summary>
    /// Toggle to the installer to the page specified by <paramref name="kind"/>.
    /// </summary>
    /// <param name="kind">The page of the installer to open.</param>
    public void ToggleTo(PluginInstallerOpenKind kind)
    {
        this.Toggle();

        if (this.IsOpen)
            this.SetOpenPage(kind);
    }

    /// <summary>
    /// Sets the current search text and marks it as prefilled.
    /// </summary>
    /// <param name="text">The search term.</param>
    public void SetSearchText(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            this.isSearchTextPrefilled = false;
            this.ClearSearch();
        }
        else
        {
            this.isSearchTextPrefilled = true;
            this.searchText = text;
            this.narrowShowingDetail = false;
            this.listView.ResetScroll();
        }
    }

    /// <summary>
    /// Clear the icon and image caches, forcing a fresh download.
    /// </summary>
    public void ClearIconCache() => this.imageCache.ClearIconCache();

    /// <inheritdoc/>
    public override void OnOpen()
    {
        this.backend.RefreshAllRepos(false);
        this.backend.ScanDevPlugins();

        if (!this.isSearchTextPrefilled)
            this.ClearSearch();

        this.backend.ResetRecentUpdateResults();
        this.profileManagerWidget.Reset();
        this.backend.CheckDalamudUpdateAsync();
    }

    /// <inheritdoc/>
    public override void OnClose()
    {
        this.configuration.QueueSave();

        if (this.isSearchTextPrefilled)
        {
            this.isSearchTextPrefilled = false;
            this.ClearSearch();
        }
    }

    /// <inheritdoc/>
    public override void Draw()
    {
        if (this.disposed)
            return;

        this.imageCache.ProcessPendingDisposals();

        this.ResolveSelectionIfDirty();
        this.EnsureValidCategorySelection();

        var query = new PluginListQuery(
            this.currentGroupKind,
            this.currentCategoryKind,
            this.searchText,
            this.sortKind,
            this.showInstalledPlugins,
            this.showUnsupportedPlugins,
            this.configuration.UseSoilPluginManager);
        var result = this.backend.QueryPlugins(in query);
        this.UpdateHighlightedCategories(result.HighlightedCategories);

        this.RefreshOperationsIfDirty();

        if (this.backend.ReposReady && this.retryingRepoUrls.Count > 0)
            this.retryingRepoUrls.Clear();

        this.DrawHeader();
        this.DrawMainContent(result);
        this.operationBarView.Draw(result, this.cachedOperations, () =>
        {
            this.IsOpen = false;
            this.configuration.QueueSave();
        });
        this.modalsView.Draw();
    }

    private void OnBackendStateChanged() => Interlocked.Exchange(ref this.selectionResolveDirty, 1);

    private void OnBackendOperationsChanged() => Interlocked.Exchange(ref this.operationsDirty, 1);

    private void ClearSearch()
    {
        this.searchText = string.Empty;
        this.narrowShowingDetail = false;
        this.listView.ResetScroll();
    }

    private void SetOpenPage(PluginInstallerOpenKind kind)
    {
        switch (kind)
        {
            case PluginInstallerOpenKind.AllPlugins:
                this.currentGroupKind = PluginCategoryManager.GroupKind.Available;
                this.currentCategoryKind = PluginCategoryManager.CategoryKind.All;
                break;
            case PluginInstallerOpenKind.InstalledPlugins:
                this.currentGroupKind = PluginCategoryManager.GroupKind.Installed;
                this.currentCategoryKind = PluginCategoryManager.CategoryKind.All;
                break;
            case PluginInstallerOpenKind.UpdateablePlugins:
                this.currentGroupKind = PluginCategoryManager.GroupKind.Installed;
                this.currentCategoryKind = PluginCategoryManager.CategoryKind.UpdateablePlugins;
                break;
            case PluginInstallerOpenKind.Changelogs:
                this.currentGroupKind = PluginCategoryManager.GroupKind.Changelog;
                this.currentCategoryKind = PluginCategoryManager.CategoryKind.All;
                break;
            case PluginInstallerOpenKind.DalamudChangelogs:
                this.currentGroupKind = PluginCategoryManager.GroupKind.Changelog;
                this.currentCategoryKind = PluginCategoryManager.CategoryKind.DalamudChangelogs;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
        }

        this.narrowShowingDetail = false;
        this.listView.ResetScroll();
    }

    private bool IsInstalledDevPluginsCategory() =>
        this.currentGroupKind == PluginCategoryManager.GroupKind.DevTools &&
        this.currentCategoryKind == PluginCategoryManager.CategoryKind.DevInstalled;

    private bool HasActivePluginFilters()
    {
        if (this.IsInstalledDevPluginsCategory())
            return false;

        var installedFilterActive = this.currentGroupKind != PluginCategoryManager.GroupKind.Installed && !this.showInstalledPlugins;
        return installedFilterActive || this.showUnsupportedPlugins;
    }

    private void ResolveSelectionIfDirty()
    {
        if (Interlocked.Exchange(ref this.selectionResolveDirty, 0) == 0 ||
            string.IsNullOrEmpty(this.selectedPluginKey))
        {
            return;
        }

        var resolved = this.backend.ResolvePluginKeyAfterCatalogChange(this.selectedPluginKey);
        if (!string.Equals(resolved, this.selectedPluginKey, StringComparison.Ordinal))
        {
            this.selectedPluginKey = resolved;
            if (string.IsNullOrEmpty(resolved))
                this.narrowShowingDetail = false;
            this.backend.InvalidateDetail();
        }
    }

    private void EnsureValidCategorySelection()
    {
        if (!this.backend.IsSelectionValid(this.currentGroupKind, this.currentCategoryKind))
            this.currentCategoryKind = this.backend.GetDefaultCategory(this.currentGroupKind);
    }

    private void UpdateHighlightedCategories(IReadOnlyList<PluginCategoryManager.CategoryKind> source)
    {
        if (ReferenceEquals(this.lastHighlightedRef, source))
            return;

        this.lastHighlightedRef = source;
        this.highlightedCategories.Clear();
        for (var i = 0; i < source.Count; i++)
            this.highlightedCategories.Add(source[i]);
    }

    private void RefreshOperationsIfDirty()
    {
        if (Interlocked.Exchange(ref this.operationsDirty, 0) == 0)
            return;

        var operations = this.backend.GetOperations();
        this.cachedOperations = operations;
        this.operationsByPluginKey.Clear();
        this.busyLockKeys.Clear();

        for (var i = 0; i < operations.Count; i++)
        {
            var candidate = operations[i];
            var candidateActive = OperationBarView.IsActiveStage(candidate.Stage);
            if (candidateActive && !string.IsNullOrEmpty(candidate.LockKey))
                this.busyLockKeys.Add(candidate.LockKey);

            if (string.IsNullOrEmpty(candidate.PluginKey))
                continue;

            if (!this.operationsByPluginKey.TryGetValue(candidate.PluginKey, out var existing))
            {
                this.operationsByPluginKey[candidate.PluginKey] = candidate;
                continue;
            }

            var existingActive = OperationBarView.IsActiveStage(existing.Stage);
            if ((candidateActive && !existingActive) ||
                (candidateActive == existingActive && candidate.StartedAtUtc >= existing.StartedAtUtc))
            {
                this.operationsByPluginKey[candidate.PluginKey] = candidate;
            }
        }
    }

    private void DrawHeader()
    {
        var style = ImGui.GetStyle();
        var scale = ImGuiHelpers.GlobalScale;
        var isProfileManager = this.currentGroupKind == PluginCategoryManager.GroupKind.Installed &&
                               this.currentCategoryKind == PluginCategoryManager.CategoryKind.PluginProfiles;
        var isChangelog = this.currentGroupKind == PluginCategoryManager.GroupKind.Changelog;
        var disableListControls = isChangelog || isProfileManager;

        var availableWidth = ImGui.GetContentRegionAvail().X;
        var rowStartX = ImGui.GetCursorPosX();
        var buttonSize = new Vector2(ImGui.GetFrameHeight());
        var sortWidth = SortOptions.Max(o => ImGui.CalcTextSize(o.Label).X) +
                        (style.FramePadding.X * 2f) +
                        ImGui.GetFrameHeight() +
                        (20f * scale);

        // 右侧控件组：[筛选] [搜索框] [清空] [刷新]
        var rightButtonsWidth = (buttonSize.X * 3f) + (style.ItemSpacing.X * 3f);
        var searchWidth = MathF.Min(280f * scale, MathF.Max(60f * scale, availableWidth - sortWidth - rightButtonsWidth - style.ItemSpacing.X));
        var rightGroupWidth = searchWidth + rightButtonsWidth;

        using (ImRaii.Disabled(disableListControls))
            this.DrawPluginSortSelector(sortWidth);

        ImGui.SameLine(MathF.Max(rowStartX + sortWidth + style.ItemSpacing.X, rowStartX + availableWidth - rightGroupWidth));

        using (ImRaii.Disabled(disableListControls))
        {
            const string filterPopupId = "###XlPluginInstaller_FilterPopup";
            var filterActive = this.HasActivePluginFilters();
            if (ImGuiComponents.IconButton(
                "###XlPluginInstaller_FilterToggle",
                FontAwesomeIcon.Filter,
                filterActive ? ImGuiColors.SuccessBackground with { W = 0.35f } : null,
                null,
                null,
                buttonSize / scale))
            {
                ImGui.OpenPopup(filterPopupId);
            }

            if (ImGui.IsItemHovered())
                ImGui.SetTooltip("筛选");

            var popupPosition = ImGui.GetItemRectMin() + new Vector2(0, ImGui.GetItemRectSize().Y + style.ItemSpacing.Y);
            ImGui.SetNextWindowPos(popupPosition, ImGuiCond.Appearing);

            using var filterPopup = ImRaii.Popup(filterPopupId, ImGuiWindowFlags.AlwaysAutoResize);
            if (filterPopup)
                this.DrawPluginFilterPopup();
        }

        ImGui.SameLine();

        using (ImRaii.Disabled(isProfileManager))
        {
            ImGui.SetNextItemWidth(searchWidth);
            var searchChanged = ImGui.InputTextWithHint(
                "###XlPluginInstaller_Search"u8,
                isChangelog ? "搜索日志" : "搜索插件",
                ref this.searchText,
                256,
                ImGuiInputTextFlags.AutoSelectAll);

            if (!isChangelog && ImGui.IsItemHovered())
                ImGui.SetTooltip("支持多词同时匹配、-词排除、\"短语\"精确匹配");

            var clearSearch = ImGui.IsItemActive() && ImGui.IsKeyPressed(ImGuiKey.Escape);

            ImGui.SameLine();
            using (ImRaii.Disabled(this.searchText.Length == 0))
                clearSearch |= ImGuiComponents.IconButton("###XlPluginInstaller_ClearSearch", FontAwesomeIcon.Times, buttonSize / scale);

            if (ImGui.IsItemHovered())
                ImGui.SetTooltip("清空搜索");

            if (clearSearch)
            {
                this.ClearSearch();
            }
            else if (searchChanged)
            {
                this.narrowShowingDetail = false;
                this.listView.ResetScroll();
            }
        }

        ImGui.SameLine();
        using (ImRaii.Disabled(!this.backend.ReposReady))
        {
            if (ImGuiComponents.IconButton("###XlPluginInstaller_Refresh", FontAwesomeIcon.SyncAlt, buttonSize / scale))
                this.backend.RefreshAllRepos(true);
        }

        if (ImGui.IsItemHovered(ImGuiHoveredFlags.AllowWhenDisabled))
            ImGui.SetTooltip(this.backend.ReposReady ? "手动刷新全部仓库" : "正在刷新仓库……");

        ImGui.Separator();
    }

    private void DrawPluginSortSelector(float width)
    {
        var sortLabel = SortOptions.First(option => option.Kind == this.sortKind).Label;
        ImGui.SetNextItemWidth(width);
        using var combo = ImRaii.Combo("###XlPluginInstaller_Sort", sortLabel);
        if (!combo)
            return;

        foreach (var option in SortOptions)
        {
            if (ImGui.Selectable(option.Label, this.sortKind == option.Kind) && this.sortKind != option.Kind)
            {
                this.sortKind = option.Kind;
                this.listView.ResetScroll();
            }
        }
    }

    private void DrawPluginFilterPopup()
    {
        var changed = false;
        var isDevCategory = this.IsInstalledDevPluginsCategory();
        var installedDisabled = this.currentGroupKind == PluginCategoryManager.GroupKind.Installed || isDevCategory;

        var includeInstalled = installedDisabled || this.showInstalledPlugins;
        var includeUnsupported = isDevCategory || this.showUnsupportedPlugins;

        using (ImRaii.Disabled(installedDisabled))
        {
            if (ImGui.Checkbox("包含已安装插件###XlPluginInstaller_FilterInstalled", ref includeInstalled) && !installedDisabled)
            {
                this.showInstalledPlugins = includeInstalled;
                changed = true;
            }
        }

        using (ImRaii.Disabled(isDevCategory))
        {
            if (ImGui.Checkbox("包含未兼容插件###XlPluginInstaller_FilterUnsupported", ref includeUnsupported) && !isDevCategory)
            {
                this.showUnsupportedPlugins = includeUnsupported;
                changed = true;
            }
        }

        ImGui.Separator();

        using (ImRaii.Disabled(!this.HasActivePluginFilters()))
        {
            if (ImGui.Button("重置筛选"))
            {
                this.showInstalledPlugins = true;
                this.showUnsupportedPlugins = false;
                changed = true;
            }
        }

        if (changed)
            this.listView.ResetScroll();
    }

    private void DrawMainContent(PluginListResult result)
    {
        var scale = ImGuiHelpers.GlobalScale;
        var mainHeight = MathF.Max(120f * scale, ImGui.GetContentRegionAvail().Y - OperationBarView.GetBarHeight());
        var mainAreaWidth = ImGui.GetContentRegionAvail().X;
        var isNarrow = mainAreaWidth < NarrowLayoutBreakpoint * scale;

        using var mainChild = ImRaii.Child("##XlInstallerMain"u8, new Vector2(-1, mainHeight), false, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse);
        if (!mainChild)
            return;

        // 左侧导航栏（固定约 168 * GlobalScale）
        using (var navChild = ImRaii.Child("##XlInstallerNav"u8, new Vector2(SidebarWidth * scale, -1), false))
        {
            if (navChild)
                this.DrawCategorySidebar(result);
        }

        ImGui.SameLine();

        // 右侧主区域（非插件列表页 / 插件列表 + 详情）
        using var rightChild = ImRaii.Child("##XlInstallerContent"u8, new Vector2(-1, -1), false, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoBackground);
        if (!rightChild)
            return;

        switch (this.currentGroupKind)
        {
            case PluginCategoryManager.GroupKind.DevTools when this.currentCategoryKind == PluginCategoryManager.CategoryKind.IconTester:
                using (var scroll = ImRaii.Child("##XlInstallerTesterScroll"u8, new Vector2(-1, -1), false))
                {
                    if (scroll)
                        this.DrawImageTester();
                }

                return;

            case PluginCategoryManager.GroupKind.Installed when this.currentCategoryKind == PluginCategoryManager.CategoryKind.PluginProfiles:
                this.profileManagerWidget.Draw();
                return;

            case PluginCategoryManager.GroupKind.Changelog:
                using (var scroll = ImRaii.Child("##XlInstallerChangelogScroll"u8, new Vector2(-1, -1), false))
                {
                    if (scroll)
                    {
                        var (showDalamud, showPlugins) = this.currentCategoryKind switch
                        {
                            PluginCategoryManager.CategoryKind.DalamudChangelogs => (true, false),
                            PluginCategoryManager.CategoryKind.PluginChangelogs => (false, true),
                            _ => (true, true),
                        };
                        this.DrawChangelogList(showDalamud, showPlugins);
                    }
                }

                return;
        }

        // 插件列表视图顶部非阻塞提示条
        this.DrawNonBlockingBanners(result);

        var showInstalledTag = this.currentGroupKind == PluginCategoryManager.GroupKind.Available;
        var hasFilters = this.HasActivePluginFilters();
        var groupByRepo = this.configuration.UseSoilPluginManager;

        if (isNarrow)
        {
            if (this.narrowShowingDetail && !string.IsNullOrEmpty(this.selectedPluginKey))
            {
                this.detailPane.Draw(
                    this.selectedPluginKey,
                    true,
                    () =>
                    {
                        this.narrowShowingDetail = false;
                        this.listView.RequestRestoreScroll();
                    },
                    this.operationsByPluginKey,
                    this.busyLockKeys);
            }
            else
            {
                using var listChild = ImRaii.Child("##XlInstallerListScroll"u8, new Vector2(-1, -1), false);
                if (listChild)
                {
                    if (this.listView.Draw(
                        result,
                        this.currentGroupKind,
                        this.currentCategoryKind,
                        this.searchText,
                        showInstalledTag,
                        hasFilters,
                        groupByRepo,
                        this.selectedPluginKey,
                        this.operationsByPluginKey,
                        this.busyLockKeys,
                        out var clickedKey))
                    {
                        this.selectedPluginKey = clickedKey;
                        this.narrowShowingDetail = true;
                    }
                }
            }

            return;
        }

        // 宽窗口三栏并排：中列表 | 右详情
        var contentAvailX = ImGui.GetContentRegionAvail().X;
        var listWidth = MathF.Max(280f * scale, contentAvailX * 0.54f);

        using (var listChild = ImRaii.Child("##XlInstallerListScroll"u8, new Vector2(listWidth, -1), true))
        {
            if (listChild)
            {
                if (this.listView.Draw(
                    result,
                    this.currentGroupKind,
                    this.currentCategoryKind,
                    this.searchText,
                    showInstalledTag,
                    hasFilters,
                    groupByRepo,
                    this.selectedPluginKey,
                    this.operationsByPluginKey,
                    this.busyLockKeys,
                    out var clickedKey))
                {
                    this.selectedPluginKey = clickedKey;
                }
            }
        }

        ImGui.SameLine();

        using var detailWrap = ImRaii.Child("##XlInstallerDetailWrap"u8, new Vector2(-1, -1), true, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse);
        if (detailWrap)
        {
            this.detailPane.Draw(
                this.selectedPluginKey,
                false,
                null,
                this.operationsByPluginKey,
                this.busyLockKeys);
        }
    }

    private void DrawCategorySidebar(PluginListResult result)
    {
        var groups = this.backend.GetGroups();
        var categories = this.backend.GetCategories();
        var scale = ImGuiHelpers.GlobalScale;
        var highlightColor = Vector4.One;
        unsafe
        {
            var ptr = ImGui.GetStyleColorVec4(ImGuiCol.NavHighlight);
            if (ptr != null)
                highlightColor = *ptr;
        }

        foreach (var groupInfo in groups)
        {
            if (groupInfo.GroupKind == PluginCategoryManager.GroupKind.DevTools && !result.HasDevPlugins)
                continue;

            var isCurrentGroup = groupInfo.GroupKind == this.currentGroupKind;
            ImGui.SetNextItemOpen(isCurrentGroup);

            if (!ImGui.CollapsingHeader(groupInfo.Name, isCurrentGroup ? ImGuiTreeNodeFlags.OpenOnDoubleClick : ImGuiTreeNodeFlags.None))
                continue;

            if (!isCurrentGroup)
            {
                this.currentGroupKind = groupInfo.GroupKind;
                this.currentCategoryKind = this.backend.GetDefaultCategory(groupInfo.GroupKind);
                this.narrowShowingDetail = false;
                this.listView.ResetScroll();
            }

            ImGui.Indent(8f * scale);
            var drawList = ImGui.GetWindowDrawList();

            foreach (var categoryKind in groupInfo.Categories)
            {
                var categoryInfo = categories.FirstOrDefault(x => x.CategoryKind == categoryKind);
                if (string.IsNullOrEmpty(categoryInfo.Name))
                    continue;
                if (categoryInfo.Condition == PluginCategoryManager.CategoryInfo.AppearCondition.DoPluginTest && !this.configuration.DoPluginTest)
                    continue;
                if (categoryInfo.Condition == PluginCategoryManager.CategoryInfo.AppearCondition.AnyHiddenPlugins && !result.HasHiddenPlugins)
                    continue;

                var count = GetCategoryBadgeCount(result, groupInfo.GroupKind, categoryKind);
                var hasHighlight = this.highlightedCategories.Contains(categoryKind);
                var isSelected = this.currentGroupKind == groupInfo.GroupKind && this.currentCategoryKind == categoryKind;

                var rowWidth = MathF.Max(20f, ImGui.GetContentRegionAvail().X - (4f * scale));
                var rowPos = ImGui.GetCursorScreenPos();
                var rowSize = new Vector2(rowWidth, ImGui.GetTextLineHeightWithSpacing());

                using (ImRaii.PushColor(ImGuiCol.Text, hasHighlight ? highlightColor : null))
                {
                    if (ImGui.Selectable($"{categoryInfo.Name}##cat_{(int)groupInfo.GroupKind}_{(int)categoryKind}", isSelected, ImGuiSelectableFlags.None, rowSize))
                    {
                        this.currentCategoryKind = categoryKind;
                        this.narrowShowingDetail = false;
                        this.listView.ResetScroll();
                    }
                }

                // 在分类行右侧绘制数量角标
                if (count.HasValue)
                {
                    var badgeText = count.Value.ToString();
                    var badgeSize = ImGui.CalcTextSize(badgeText);
                    var padX = 5f * scale;
                    var badgeMin = new Vector2(rowPos.X + rowWidth - badgeSize.X - (padX * 2f) - (2f * scale), rowPos.Y + 1f);
                    var badgeMax = new Vector2(badgeMin.X + badgeSize.X + (padX * 2f), rowPos.Y + ImGui.GetTextLineHeight() + 1f);
                    var badgeColor = categoryKind == PluginCategoryManager.CategoryKind.UpdateablePlugins && count.Value > 0
                        ? ImGuiColors.TankBlue
                        : categoryKind == PluginCategoryManager.CategoryKind.IncompatiblePlugins && count.Value > 0
                            ? ImGuiColors.ErrorForeground
                            : ImGuiColors.DalamudGrey2;

                    drawList.AddRectFilled(badgeMin, badgeMax, ImGui.ColorConvertFloat4ToU32(badgeColor with { W = 0.2f }), 6f * scale);
                    drawList.AddText(new Vector2(badgeMin.X + padX, rowPos.Y + 1f), ImGui.GetColorU32(badgeColor), badgeText);
                }
            }

            ImGui.Unindent(8f * scale);
            ImGuiHelpers.ScaledDummy(4);
        }
    }

    private static int? GetCategoryBadgeCount(
        PluginListResult result,
        PluginCategoryManager.GroupKind groupKind,
        PluginCategoryManager.CategoryKind categoryKind)
    {
        if (groupKind == PluginCategoryManager.GroupKind.Installed)
        {
            return categoryKind switch
            {
                PluginCategoryManager.CategoryKind.All => result.InstalledCount,
                PluginCategoryManager.CategoryKind.UpdateablePlugins => result.UpdatableCount,
                PluginCategoryManager.CategoryKind.EnabledPlugins => result.EnabledCount,
                PluginCategoryManager.CategoryKind.DisabledPlugins => result.DisabledCount,
                PluginCategoryManager.CategoryKind.IncompatiblePlugins => result.IncompatibleCount,
                PluginCategoryManager.CategoryKind.FavoritePlugins => result.FavoriteCount,
                PluginCategoryManager.CategoryKind.IsTesting => result.TestingCount,
                _ => null,
            };
        }

        if (groupKind == PluginCategoryManager.GroupKind.DevTools &&
            categoryKind == PluginCategoryManager.CategoryKind.DevInstalled)
        {
            return result.DevCount;
        }

        return null;
    }

    private void DrawNonBlockingBanners(PluginListResult result)
    {
        var scale = ImGuiHelpers.GlobalScale;

        // 加载中非阻塞提示
        if (!this.backend.IsReady)
        {
            DrawBannerBox(ImGuiColors.InfoBackground with { W = 0.25f }, () =>
            {
                ImGui.TextColored(ImGuiColors.InfoForeground, "正在加载插件与仓库……已就绪内容可先浏览。");

                if (DateTime.Now - this.timeLoaded > TimeSpan.FromSeconds(30))
                {
                    ImGui.TextColored(ImGuiColors.AttentionForeground, "有插件正在阻止插件安装器加载，可尝试以安全模式重启。");
                    if (ImGui.SmallButton("以安全模式重启"))
                    {
                        this.configuration.PluginSafeMode = true;
                        this.configuration.ForceSave();
                        Dalamud.RestartGame();
                    }
                }
            });
        }

        // 安全模式警告
        if (result.SafeMode)
        {
            DrawBannerBox(ImGuiColors.WarningBackground with { W = 0.28f }, () =>
            {
                ImGui.TextColored(ImGuiColors.WarningForeground, "安全模式已启用，不会加载任何插件；可从“已安装插件”删除问题插件后重启游戏。");
            });
        }

        // Dalamud 新版本提示
        if (!string.IsNullOrEmpty(result.StaleDalamudNewVersion))
        {
            DrawBannerBox(ImGuiColors.AttentionBackground with { W = 0.28f }, () =>
            {
                ImGui.TextColored(
                    ImGuiColors.AttentionForeground,
                    $"Dalamud 有新版本可用（当前：{Versioning.GetScmVersion()}；新版本：{result.StaleDalamudNewVersion}），请重启游戏以保持兼容。");
            });
        }

        // 失败仓库独立重试条（不阻塞其余已就绪仓库）
        for (var i = 0; i < result.Repos.Count; i++)
        {
            var repo = result.Repos[i];
            var isRetrying = this.retryingRepoUrls.Contains(repo.RepoUrl);
            if (repo.State != PluginRepositoryState.Fail && !isRetrying)
                continue;

            using var repoId = ImRaii.PushId($"failed_repo|{repo.RepoUrl}");
            DrawBannerBox(ImGuiColors.ErrorBackground with { W = 0.22f }, () =>
            {
                using (ImRaii.Disabled(isRetrying))
                {
                    if (ImGui.SmallButton(isRetrying ? "重试中……" : "重试"))
                    {
                        this.retryingRepoUrls.Add(repo.RepoUrl);
                        this.backend.RefreshRepo(repo.RepoUrl);
                    }
                }

                ImGui.SameLine();
                if (ImGui.SmallButton("查看日志"))
                    Service<DalamudInterface>.Get().OpenLogWindow();

                ImGui.SameLine();
                ImGui.TextColored(ImGuiColors.ErrorForeground, $"仓库加载失败：{repo.RepoUrl}");
                if (ImGui.IsItemHovered())
                {
                    var tip = repo.LastSuccessUtc is { } lastOk
                        ? $"正在使用上次结果，最后成功刷新：{lastOk.ToLocalTime():yyyy-MM-dd HH:mm:ss}"
                        : "此仓库尚未成功加载。";
                    if (!string.IsNullOrEmpty(repo.LastError))
                        tip += $"\n原因：{repo.LastError}";
                    ImGui.SetTooltip(tip);
                }
            });
        }

        _ = scale;
    }

    private static void DrawBannerBox(Vector4 bgColor, Action drawContent)
    {
        var pad = ImGuiHelpers.ScaledVector2(8, 5);
        using (ImRaii.PushColor(ImGuiCol.FrameBg, bgColor))
        using (ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, pad))
        {
            var drawList = ImGui.GetWindowDrawList();
            var startPos = ImGui.GetCursorScreenPos();
            var availX = ImGui.GetContentRegionAvail().X;

            drawList.ChannelsSplit(2);
            drawList.ChannelsSetCurrent(1);

            ImGui.SetCursorScreenPos(startPos + pad);
            ImGui.BeginGroup();
            drawContent();
            ImGui.EndGroup();
            var endPos = ImGui.GetItemRectMax() + pad;

            drawList.ChannelsSetCurrent(0);
            drawList.AddRectFilled(startPos, new Vector2(startPos.X + availX, endPos.Y), ImGui.ColorConvertFloat4ToU32(bgColor), 4f * ImGuiHelpers.GlobalScale);
            drawList.ChannelsMerge();

            ImGui.SetCursorScreenPos(new Vector2(startPos.X, endPos.Y + (4f * ImGuiHelpers.GlobalScale)));
            ImGui.Dummy(Vector2.Zero);
        }
    }
}
