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
    private const float SidebarWidth = 128f;
    private const float CompactDefaultWidth = 760f;
    private const float DefaultDetailWidth = 480f;
    private const float WideUtilityDefaultWidth = 980f;
    private const float MinCompactWidth = 540f;
    private const float MinExpandedWidth = 900f;
    private const float MinManagementWidth = 860f;
    private const float DefaultWindowHeight = 640f;
    private const float MinWindowHeight = 480f;

    private enum WindowWidthMode
    {
        CompactList,
        ExpandedDetail,
        WideUtility,
    }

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
    private readonly RepoManagerView repoManagerView;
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
    private bool hasInitializedWindowMode;
    private WindowWidthMode lastWindowMode = WindowWidthMode.CompactList;
    private float rememberedCompactWidth = CompactDefaultWidth;
    private float rememberedDetailDelta = DefaultDetailWidth;
    private float rememberedWideUtilityWidth = WideUtilityDefaultWidth;
    private float lastLogicalWidth = CompactDefaultWidth;
    private float lastLogicalHeight = DefaultWindowHeight;
    private float? pendingTargetWidth;
    private bool appliedOneShotSize;
    private float lastCompactListLogicalWidth = CompactDefaultWidth - SidebarWidth - 26f;

    private int selectionResolveDirty;
    private int operationsDirty = 1;
    private IReadOnlyList<PluginOperationSnapshot> cachedOperations = [];
    private IReadOnlyList<PluginCategoryManager.CategoryKind>? lastHighlightedRef;
    private bool failedReposExpanded;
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

        this.Size = new Vector2(CompactDefaultWidth, DefaultWindowHeight);
        this.SizeCondition = ImGuiCond.FirstUseEver;
        this.SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2(MinCompactWidth, MinWindowHeight),
        };

        this.backend = new PluginInstallerBackend(configuration);
        this.backend.StateChanged += this.OnBackendStateChanged;
        this.backend.OperationsChanged += this.OnBackendOperationsChanged;

        this.modalsView = new InstallerModalsView(this.WindowName, this.backend);
        this.listView = new PluginListView(this.backend, this.imageCache, this.configuration, this.modalsView);
        this.detailPane = new PluginDetailPane(this.backend, this.imageCache, this.configuration, this.modalsView);
        this.operationBarView = new OperationBarView(this.backend, this.configuration, this.modalsView);
        this.profileManagerWidget = new ProfileManagerWidget(this.backend, this.modalsView.ShowError);
        this.repoManagerView = new RepoManagerView(this.backend);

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
        this.profileManagerWidget.Dispose();
        this.repoManagerView.Dispose();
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
    /// 打开安装器并切换到插件仓库管理视图。
    /// </summary>
    public void OpenToRepositories()
    {
        this.IsOpen = true;
        this.currentGroupKind = PluginCategoryManager.GroupKind.Management;
        this.currentCategoryKind = PluginCategoryManager.CategoryKind.Repositories;
        this.selectedPluginKey = null;
        this.narrowShowingDetail = false;
        this.listView.ResetScroll();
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
        this.repoManagerView.Reset();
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
    public override void PreDraw()
    {
        if (this.disposed)
            return;

        var scale = ImGuiHelpers.GlobalScale;
        var maxViewportW = GetMaxViewportLogicalWidth(scale);
        var desiredMode = this.GetDesiredWidthMode();
        var modeMinWidth = desiredMode switch
        {
            WindowWidthMode.ExpandedDetail => MinExpandedWidth,
            WindowWidthMode.WideUtility => MinManagementWidth,
            _ => MinCompactWidth,
        };

        this.SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2(MathF.Min(modeMinWidth, maxViewportW), MinWindowHeight),
        };

        if (this.hasInitializedWindowMode && desiredMode != this.lastWindowMode)
        {
            this.pendingTargetWidth = this.ComputeTransitionTargetWidth(this.lastWindowMode, desiredMode, this.lastLogicalWidth);
            this.lastWindowMode = desiredMode;
        }

        if (this.pendingTargetWidth.HasValue)
        {
            var clampedMin = MathF.Min(modeMinWidth, maxViewportW);
            var targetW = Math.Clamp(this.pendingTargetWidth.Value, clampedMin, maxViewportW);
            var height = this.lastLogicalHeight > 100f ? this.lastLogicalHeight : DefaultWindowHeight;
            this.Size = new Vector2(targetW, height);
            this.SizeCondition = ImGuiCond.Always;
            this.appliedOneShotSize = true;
            this.pendingTargetWidth = null;
        }
        else if (this.appliedOneShotSize)
        {
            this.Size = null;
            this.SizeCondition = ImGuiCond.None;
            this.appliedOneShotSize = false;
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
        this.SyncWindowSizeMemory();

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

        this.DrawMainContent(result);
        var isRepositoriesPage = this.currentGroupKind == PluginCategoryManager.GroupKind.Management &&
                                 this.currentCategoryKind == PluginCategoryManager.CategoryKind.Repositories;
        this.operationBarView.Draw(result, this.cachedOperations, isRepositoriesPage, this.OpenToRepositories);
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
            case PluginInstallerOpenKind.DalamudChangelogs:
                this.currentGroupKind = PluginCategoryManager.GroupKind.Management;
                this.currentCategoryKind = PluginCategoryManager.CategoryKind.PluginChangelogs;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
        }

        this.selectedPluginKey = null;
        this.narrowShowingDetail = false;
        this.listView.ResetScroll();
    }

    private WindowWidthMode GetDesiredWidthMode()
    {
        if (this.currentGroupKind == PluginCategoryManager.GroupKind.Management)
            return WindowWidthMode.WideUtility;

        if (this.currentGroupKind == PluginCategoryManager.GroupKind.DevTools &&
            this.currentCategoryKind == PluginCategoryManager.CategoryKind.IconTester)
        {
            return WindowWidthMode.WideUtility;
        }

        return string.IsNullOrEmpty(this.selectedPluginKey)
            ? WindowWidthMode.CompactList
            : WindowWidthMode.ExpandedDetail;
    }

    private static float GetMaxViewportLogicalWidth(float scale)
    {
        var vpWidth = ImGuiHelpers.MainViewport.WorkSize.X;
        if (vpWidth <= 1f)
            vpWidth = ImGui.GetIO().DisplaySize.X;

        var logicalVp = scale > 0f ? vpWidth / scale : vpWidth;
        return MathF.Max(400f, logicalVp - 20f);
    }

    private float ComputeTransitionTargetWidth(WindowWidthMode fromMode, WindowWidthMode toMode, float currentLogicalWidth)
    {
        return (fromMode, toMode) switch
        {
            (WindowWidthMode.CompactList, WindowWidthMode.ExpandedDetail) => this.rememberedCompactWidth + this.rememberedDetailDelta,
            (WindowWidthMode.ExpandedDetail, WindowWidthMode.CompactList) => this.rememberedCompactWidth,
            (WindowWidthMode.CompactList, WindowWidthMode.WideUtility) => MathF.Max(currentLogicalWidth, this.rememberedWideUtilityWidth),
            (WindowWidthMode.WideUtility, WindowWidthMode.CompactList) => this.rememberedCompactWidth,
            (WindowWidthMode.WideUtility, WindowWidthMode.ExpandedDetail) => MathF.Max(this.rememberedCompactWidth + this.rememberedDetailDelta, MinExpandedWidth),
            (WindowWidthMode.ExpandedDetail, WindowWidthMode.WideUtility) => MathF.Max(currentLogicalWidth, MinManagementWidth),
            _ => currentLogicalWidth,
        };
    }

    private void SyncWindowSizeMemory()
    {
        if (this.appliedOneShotSize || this.pendingTargetWidth.HasValue)
            return;

        var scale = ImGuiHelpers.GlobalScale;
        var currentLogicalSize = scale > 0f ? ImGui.GetWindowSize() / scale : ImGui.GetWindowSize();
        if (currentLogicalSize.X <= 100f || currentLogicalSize.Y <= 100f)
            return;

        var desiredMode = this.GetDesiredWidthMode();
        if (!this.hasInitializedWindowMode)
        {
            this.hasInitializedWindowMode = true;
            this.lastWindowMode = desiredMode;
            this.lastLogicalHeight = currentLogicalSize.Y;

            // 若旧版 imgui.ini 残留了过宽的窗口尺寸且当前为紧凑列表态，触发一次缩回默认宽度
            if (desiredMode == WindowWidthMode.CompactList && currentLogicalSize.X > CompactDefaultWidth + 100f)
            {
                this.rememberedCompactWidth = CompactDefaultWidth;
                this.lastLogicalWidth = CompactDefaultWidth;
                this.pendingTargetWidth = CompactDefaultWidth;
            }
            else
            {
                this.lastLogicalWidth = currentLogicalSize.X;
                this.UpdateRememberedWidthForMode(desiredMode, currentLogicalSize.X);
            }

            return;
        }

        if (desiredMode != this.lastWindowMode)
            return;

        this.lastLogicalWidth = currentLogicalSize.X;
        this.lastLogicalHeight = currentLogicalSize.Y;
        this.UpdateRememberedWidthForMode(this.lastWindowMode, currentLogicalSize.X);
    }

    private void UpdateRememberedWidthForMode(WindowWidthMode mode, float logicalWidth)
    {
        switch (mode)
        {
            case WindowWidthMode.CompactList:
                this.rememberedCompactWidth = MathF.Max(MinCompactWidth, logicalWidth);
                break;
            case WindowWidthMode.ExpandedDetail:
                this.rememberedDetailDelta = Math.Clamp(logicalWidth - this.rememberedCompactWidth, 360f, 800f);
                break;
            case WindowWidthMode.WideUtility:
                this.rememberedWideUtilityWidth = MathF.Max(MinManagementWidth, logicalWidth);
                break;
        }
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
        if (this.currentGroupKind == PluginCategoryManager.GroupKind.DevTools &&
            this.configuration.DevMode != true)
        {
            this.currentGroupKind = PluginCategoryManager.GroupKind.Installed;
            this.currentCategoryKind = PluginCategoryManager.CategoryKind.All;
        }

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
        var isChangelog = this.currentGroupKind == PluginCategoryManager.GroupKind.Management &&
                          this.currentCategoryKind == PluginCategoryManager.CategoryKind.PluginChangelogs;
        var isIconTester = this.currentGroupKind == PluginCategoryManager.GroupKind.DevTools &&
                           this.currentCategoryKind == PluginCategoryManager.CategoryKind.IconTester;
        var disableListControls = isChangelog || isIconTester;

        var availableWidth = ImGui.GetContentRegionAvail().X;
        var buttonSize = new Vector2(ImGui.GetFrameHeight());
        var sortWidth = SortOptions.Max(o => ImGui.CalcTextSize(o.Label).X) +
                        (style.FramePadding.X * 2f) +
                        ImGui.GetFrameHeight() +
                        (20f * scale);

        // 工具栏布局：[搜索框(弹性)] [清空]  |  [排序下拉] [筛选] [分组|平铺]
        var groupSegW = ImGui.CalcTextSize("分组").X + (style.FramePadding.X * 2f);
        var flatSegW = ImGui.CalcTextSize("平铺").X + (style.FramePadding.X * 2f);
        var clearAndRightButtonsWidth = (buttonSize.X * 2f) + groupSegW + flatSegW + (style.ItemSpacing.X * 4f) + sortWidth;
        var searchWidth = MathF.Max(80f * scale, availableWidth - clearAndRightButtonsWidth);

        using (ImRaii.Disabled(isIconTester))
        {
            ImGui.SetNextItemWidth(searchWidth);
            var searchChanged = ImGui.InputTextWithHint(
                "###XlPluginInstaller_Search"u8,
                isChangelog ? "搜索日志" : "搜索插件",
                ref this.searchText,
                256,
                ImGuiInputTextFlags.AutoSelectAll);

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
        using (ImRaii.Disabled(disableListControls))
            this.DrawPluginSortSelector(sortWidth);

        ImGui.SameLine();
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
        using (ImRaii.Disabled(disableListControls))
        {
            var grouped = this.configuration.UseSoilPluginManager;
            if (DrawSegmentButton("分组##XlPluginInstaller_SegGroup", new Vector2(groupSegW, buttonSize.Y), grouped) && !grouped)
            {
                this.configuration.UseSoilPluginManager = true;
                this.configuration.QueueSave();
                this.listView.ResetScroll();
            }

            ImGui.SameLine(0f, 0f);
            if (DrawSegmentButton("平铺##XlPluginInstaller_SegFlat", new Vector2(flatSegW, buttonSize.Y), !grouped) && grouped)
            {
                this.configuration.UseSoilPluginManager = false;
                this.configuration.QueueSave();
                this.listView.ResetScroll();
            }
        }

        ImGui.Separator();
    }

    private static bool DrawSegmentButton(string label, Vector2 size, bool selected)
    {
        var btnCol = selected ? ImGuiColors.TankBlue with { W = 0.55f } : ImGuiColors.DalamudGrey with { W = 0.14f };
        var hoverCol = selected ? ImGuiColors.TankBlue with { W = 0.68f } : ImGuiColors.DalamudGrey with { W = 0.26f };
        var activeCol = selected ? ImGuiColors.TankBlue with { W = 0.80f } : ImGuiColors.DalamudGrey with { W = 0.36f };
        var textCol = selected ? Vector4.One : ImGuiColors.DalamudGrey2;

        using var c1 = ImRaii.PushColor(ImGuiCol.Button, btnCol);
        using var c2 = ImRaii.PushColor(ImGuiCol.ButtonHovered, hoverCol);
        using var c3 = ImRaii.PushColor(ImGuiCol.ButtonActive, activeCol);
        using var c4 = ImRaii.PushColor(ImGuiCol.Text, textCol);
        return ImGui.Button(label, size);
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
        var isNarrow = GetMaxViewportLogicalWidth(scale) < MinExpandedWidth;
        var wasExpandedAtFrameStart = !string.IsNullOrEmpty(this.selectedPluginKey);

        using var mainChild = ImRaii.Child("##XlInstallerMain"u8, new Vector2(-1, mainHeight), false, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse);
        if (!mainChild)
            return;

        // 左侧导航栏（固定约 128 * GlobalScale）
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
                this.DrawHeader();
                using (var scroll = ImRaii.Child("##XlInstallerTesterScroll"u8, new Vector2(-1, -1), false))
                {
                    if (scroll)
                        this.DrawImageTester();
                }

                return;

            case PluginCategoryManager.GroupKind.Management when this.currentCategoryKind == PluginCategoryManager.CategoryKind.PluginProfiles:
                this.profileManagerWidget.Draw();
                return;

            case PluginCategoryManager.GroupKind.Management when this.currentCategoryKind == PluginCategoryManager.CategoryKind.Repositories:
                this.repoManagerView.Draw();
                return;

            case PluginCategoryManager.GroupKind.Management when this.currentCategoryKind == PluginCategoryManager.CategoryKind.PluginChangelogs:
                this.DrawHeader();
                using (var scroll = ImRaii.Child("##XlInstallerChangelogScroll"u8, new Vector2(-1, -1), false))
                {
                    if (scroll)
                        this.DrawChangelogList(false, true);
                }

                return;
        }

        var showInstalledTag = this.currentGroupKind == PluginCategoryManager.GroupKind.Available;
        var hasFilters = this.HasActivePluginFilters();
        var groupByRepo = this.configuration.UseSoilPluginManager;
        Action searchAllCallback = () =>
        {
            this.currentGroupKind = PluginCategoryManager.GroupKind.Available;
            this.currentCategoryKind = PluginCategoryManager.CategoryKind.All;
            this.narrowShowingDetail = false;
            this.listView.ResetScroll();
        };
        Action closeDetailCallback = () =>
        {
            this.selectedPluginKey = null;
            this.narrowShowingDetail = false;
            this.listView.RequestRestoreScroll();
        };
        Action openReposCallback = this.OpenToRepositories;

        if (isNarrow)
        {
            if (this.narrowShowingDetail && !string.IsNullOrEmpty(this.selectedPluginKey))
            {
                this.detailPane.Draw(
                    this.selectedPluginKey,
                    true,
                    closeDetailCallback,
                    this.operationsByPluginKey,
                    this.busyLockKeys);
            }
            else
            {
                this.DrawListColumnContent(
                    result,
                    showInstalledTag,
                    hasFilters,
                    groupByRepo,
                    searchAllCallback,
                    openReposCallback);
            }

            return;
        }

        // 无选中详情（或刚在同帧点选、尚未完成下一帧扩容）时，仅渲染列表占满主区域
        // 与展开态保持相同的 ##XlInstallerListColumn 容器路径，避免子窗口重建导致滚动条闪烁抖动
        if (!wasExpandedAtFrameStart || string.IsNullOrEmpty(this.selectedPluginKey))
        {
            if (!this.appliedOneShotSize && !this.pendingTargetWidth.HasValue && string.IsNullOrEmpty(this.selectedPluginKey) && scale > 0f)
            {
                var availLogical = ImGui.GetContentRegionAvail().X / scale;
                if (availLogical > 100f)
                    this.lastCompactListLogicalWidth = availLogical;
            }

            using var compactListColumn = ImRaii.Child("##XlInstallerListColumn"u8, new Vector2(-1, -1), false, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoBackground);
            if (compactListColumn)
            {
                this.DrawListColumnContent(
                    result,
                    showInstalledTag,
                    hasFilters,
                    groupByRepo,
                    searchAllCallback,
                    openReposCallback);
            }

            return;
        }

        // 宽窗口三栏并排：中列表（锁定紧凑态宽度）| 右详情
        var detailKeyForFrame = this.selectedPluginKey;
        var contentAvailX = ImGui.GetContentRegionAvail().X;
        var spacing = ImGui.GetStyle().ItemSpacing.X;
        var maxListPx = MathF.Max(260f * scale, contentAvailX - spacing - (300f * scale));
        var listWidth = Math.Clamp(this.lastCompactListLogicalWidth * scale, 260f * scale, maxListPx);

        using (var listColumn = ImRaii.Child("##XlInstallerListColumn"u8, new Vector2(listWidth, -1), false, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoBackground))
        {
            if (listColumn)
            {
                this.DrawListColumnContent(
                    result,
                    showInstalledTag,
                    hasFilters,
                    groupByRepo,
                    searchAllCallback,
                    openReposCallback);
            }
        }

        ImGui.SameLine();

        using var detailWrap = ImRaii.Child("##XlInstallerDetailWrap"u8, new Vector2(-1, -1), true, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse);
        if (detailWrap)
        {
            this.detailPane.Draw(
                detailKeyForFrame,
                false,
                closeDetailCallback,
                this.operationsByPluginKey,
                this.busyLockKeys);
        }
    }

    private void DrawListColumnContent(
        PluginListResult result,
        bool showInstalledTag,
        bool hasFilters,
        bool groupByRepo,
        Action searchAllCallback,
        Action openReposCallback)
    {
        this.DrawHeader();
        this.DrawNonBlockingBanners(result);

        using var listChild = ImRaii.Child("##XlInstallerListScroll"u8, new Vector2(-1, -1), false);
        if (!listChild)
            return;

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
            out var clickedKey,
            searchAllCallback,
            openReposCallback))
        {
            if (clickedKey == this.selectedPluginKey)
            {
                this.selectedPluginKey = null;
                this.narrowShowingDetail = false;
            }
            else
            {
                this.selectedPluginKey = clickedKey;
                this.narrowShowingDetail = true;
            }
        }
    }

    private void DrawCategorySidebar(PluginListResult result)
    {
        var groups = this.backend.GetGroups();
        var categories = this.backend.GetCategories();
        var scale = ImGuiHelpers.GlobalScale;
        var drawList = ImGui.GetWindowDrawList();
        var highlightColor = Vector4.One;
        unsafe
        {
            var ptr = ImGui.GetStyleColorVec4(ImGuiCol.NavHighlight);
            if (ptr != null)
                highlightColor = *ptr;
        }

        // 顶层无标题列表
        ReadOnlySpan<(PluginCategoryManager.GroupKind Group, PluginCategoryManager.CategoryKind Category)> topItems =
        [
            (PluginCategoryManager.GroupKind.Available, PluginCategoryManager.CategoryKind.All),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.All),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.UpdateablePlugins),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.EnabledPlugins),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.DisabledPlugins),
            (PluginCategoryManager.GroupKind.Available, PluginCategoryManager.CategoryKind.AvailableForTesting),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.FavoritePlugins),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.IsTesting),
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.IncompatiblePlugins),
        ];

        foreach (var (groupKind, categoryKind) in topItems)
            this.DrawSidebarCategoryItem(result, categories, groupKind, categoryKind, highlightColor, scale, drawList);

        // 分类（Tag 分类 + 已隐藏）
        ImGuiHelpers.ScaledDummy(3);
        ImGui.Separator();
        ImGuiHelpers.ScaledDummy(2);
        using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
            ImGui.TextUnformatted("分类");
        ImGuiHelpers.ScaledDummy(1);

        var availableGroup = groups.FirstOrDefault(g => g.GroupKind == PluginCategoryManager.GroupKind.Available);
        if (availableGroup.Categories != null)
        {
            foreach (var categoryKind in availableGroup.Categories)
            {
                if ((int)categoryKind < 100)
                    continue;

                this.DrawSidebarCategoryItem(result, categories, PluginCategoryManager.GroupKind.Available, categoryKind, highlightColor, scale, drawList);
            }
        }

        this.DrawSidebarCategoryItem(result, categories, PluginCategoryManager.GroupKind.Available, PluginCategoryManager.CategoryKind.Hidden, highlightColor, scale, drawList);

        // 无标题管理列表（不含 Repositories，其入口位于底栏）
        ImGuiHelpers.ScaledDummy(3);
        ImGui.Separator();
        ImGuiHelpers.ScaledDummy(2);
        this.DrawSidebarCategoryItem(result, categories, PluginCategoryManager.GroupKind.Management, PluginCategoryManager.CategoryKind.PluginProfiles, highlightColor, scale, drawList);
        this.DrawSidebarCategoryItem(result, categories, PluginCategoryManager.GroupKind.Management, PluginCategoryManager.CategoryKind.PluginChangelogs, highlightColor, scale, drawList);

        // 开发工具（仅开发者模式）
        if (this.configuration.DevMode == true)
        {
            ImGuiHelpers.ScaledDummy(3);
            ImGui.Separator();
            ImGuiHelpers.ScaledDummy(2);
            using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
                ImGui.TextUnformatted("开发工具");
            ImGuiHelpers.ScaledDummy(1);
            this.DrawSidebarCategoryItem(result, categories, PluginCategoryManager.GroupKind.DevTools, PluginCategoryManager.CategoryKind.DevInstalled, highlightColor, scale, drawList);
            this.DrawSidebarCategoryItem(result, categories, PluginCategoryManager.GroupKind.DevTools, PluginCategoryManager.CategoryKind.IconTester, highlightColor, scale, drawList);
        }
    }

    private void DrawSidebarCategoryItem(
        PluginListResult result,
        IReadOnlyList<PluginCategoryManager.CategoryInfo> categories,
        PluginCategoryManager.GroupKind groupKind,
        PluginCategoryManager.CategoryKind categoryKind,
        Vector4 highlightColor,
        float scale,
        ImDrawListPtr drawList)
    {
        var categoryInfo = categories.FirstOrDefault(x => x.CategoryKind == categoryKind);
        if (string.IsNullOrEmpty(categoryInfo.Name))
            return;

        if (categoryInfo.Condition == PluginCategoryManager.CategoryInfo.AppearCondition.DoPluginTest && !this.configuration.DoPluginTest)
            return;

        if (categoryInfo.Condition == PluginCategoryManager.CategoryInfo.AppearCondition.AnyHiddenPlugins && !result.HasHiddenPlugins)
            return;

        if (groupKind == PluginCategoryManager.GroupKind.Installed &&
            categoryKind == PluginCategoryManager.CategoryKind.IncompatiblePlugins &&
            result.IncompatibleCount == 0)
        {
            return;
        }

        var displayName = GetCategoryDisplayName(groupKind, categoryKind, categoryInfo.Name);
        var count = GetCategoryBadgeCount(result, groupKind, categoryKind);
        var hasHighlight = groupKind == PluginCategoryManager.GroupKind.Available && this.highlightedCategories.Contains(categoryKind);
        var isSelected = this.currentGroupKind == groupKind && this.currentCategoryKind == categoryKind;

        var indent = 6f * scale;
        var rowPos = ImGui.GetCursorScreenPos();
        var rowWidth = MathF.Max(20f, ImGui.GetContentRegionAvail().X - (4f * scale));
        var rowSize = new Vector2(rowWidth, ImGui.GetTextLineHeightWithSpacing());

        ImGui.Indent(indent);
        using (ImRaii.PushColor(ImGuiCol.Text, hasHighlight ? highlightColor : null))
        {
            var labelWidth = MathF.Max(20f, rowWidth - indent);
            if (ImGui.Selectable($"{displayName}##cat_{(int)groupKind}_{(int)categoryKind}", isSelected, ImGuiSelectableFlags.None, new Vector2(labelWidth, rowSize.Y)))
            {
                this.currentGroupKind = groupKind;
                this.currentCategoryKind = categoryKind;
                this.selectedPluginKey = null;
                this.narrowShowingDetail = false;
                this.listView.ResetScroll();
            }
        }

        ImGui.Unindent(indent);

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

            drawList.AddRectFilled(badgeMin, badgeMax, ImGui.ColorConvertFloat4ToU32(badgeColor with { W = 0.22f }), 6f * scale);
            drawList.AddText(new Vector2(badgeMin.X + padX, rowPos.Y + 1f), ImGui.GetColorU32(badgeColor), badgeText);
        }
    }

    private static string GetCategoryDisplayName(
        PluginCategoryManager.GroupKind groupKind,
        PluginCategoryManager.CategoryKind categoryKind,
        string fallbackName)
    {
        return (groupKind, categoryKind) switch
        {
            (PluginCategoryManager.GroupKind.Available, PluginCategoryManager.CategoryKind.All) => "全部",
            (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.All) => "已安装",
            (PluginCategoryManager.GroupKind.Management, PluginCategoryManager.CategoryKind.PluginChangelogs) => "更新日志",
            _ => fallbackName,
        };
    }

    private static int? GetCategoryBadgeCount(
        PluginListResult result,
        PluginCategoryManager.GroupKind groupKind,
        PluginCategoryManager.CategoryKind categoryKind)
    {
        if (groupKind == PluginCategoryManager.GroupKind.Available)
        {
            return result.AvailableCategoryCounts != null &&
                   result.AvailableCategoryCounts.TryGetValue(categoryKind, out var availableCount)
                ? availableCount
                : null;
        }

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

        if (groupKind == PluginCategoryManager.GroupKind.Management &&
            categoryKind == PluginCategoryManager.CategoryKind.PluginProfiles)
        {
            return result.PresetCount;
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
        // 加载中非阻塞提示
        if (!this.backend.IsReady)
        {
            DrawBannerBox(ImGuiColors.InfoBackground with { W = 0.25f }, () =>
            {
                ImGui.TextColored(ImGuiColors.InfoForeground, "正在加载插件与仓库……");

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
                ImGui.TextColored(ImGuiColors.WarningForeground, "安全模式已启用；请在“已安装”中删除问题插件后重启游戏。");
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

        // 单行可折叠失败仓库 Banner（不阻塞其余已就绪仓库）
        var failedRepos = result.Repos.Where(r => r.State == PluginRepositoryState.Fail).ToList();
        if (failedRepos.Count > 0)
        {
            DrawBannerBox(ImGuiColors.ErrorBackground with { W = 0.22f }, () =>
            {
                using (ImRaii.PushFont(InterfaceManager.IconFont))
                using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.ErrorForeground))
                    ImGui.TextUnformatted(FontAwesomeIcon.ExclamationTriangle.ToIconString());

                ImGui.SameLine();
                ImGui.TextColored(ImGuiColors.ErrorForeground, $"{failedRepos.Count} 个仓库刷新失败");

                ImGui.SameLine();
                var anyRetrying = failedRepos.Any(r => this.retryingRepoUrls.Contains(r.RepoUrl));
                using (ImRaii.Disabled(anyRetrying))
                {
                    if (ImGui.SmallButton(anyRetrying ? "重试中……" : "重试全部"))
                    {
                        foreach (var repo in failedRepos)
                            this.retryingRepoUrls.Add(repo.RepoUrl);
                        this.backend.RetryAllFailedRepos();
                    }
                }

                ImGui.SameLine();
                if (ImGui.SmallButton(this.failedReposExpanded ? "收起" : "展开"))
                    this.failedReposExpanded = !this.failedReposExpanded;

                ImGui.SameLine();
                if (ImGui.SmallButton("管理仓库"))
                    this.OpenToRepositories();

                if (this.failedReposExpanded)
                {
                    ImGui.Separator();
                    for (var i = 0; i < failedRepos.Count; i++)
                    {
                        var repo = failedRepos[i];
                        var isRetrying = this.retryingRepoUrls.Contains(repo.RepoUrl);
                        using var repoId = ImRaii.PushId($"failed_repo_row|{repo.RepoUrl}");

                        using (ImRaii.Disabled(isRetrying))
                        {
                            if (ImGui.SmallButton(isRetrying ? "重试中……" : "重试"))
                            {
                                this.retryingRepoUrls.Add(repo.RepoUrl);
                                this.backend.RefreshSingleRepo(repo.RepoUrl);
                            }
                        }

                        ImGui.SameLine();
                        var repoName = PluginInstallerFormatting.FormatRepoDisplayName(repo.RepoUrl);
                        ImGui.TextColored(ImGuiColors.ErrorForeground, repoName);
                        if (ImGui.IsItemHovered())
                        {
                            var tip = repo.LastSuccessUtc is { } lastOk
                                ? $"{repo.RepoUrl}\n上次刷新：{lastOk.ToLocalTime():yyyy-MM-dd HH:mm:ss}"
                                : repo.RepoUrl;
                            if (!string.IsNullOrEmpty(repo.LastError))
                                tip += $"\n原因：{repo.LastError}";
                            ImGui.SetTooltip(tip);
                        }

                        if (!string.IsNullOrEmpty(repo.LastError))
                        {
                            ImGui.SameLine();
                            var errSummary = PluginInstallerFormatting.ExtractFirstLine(repo.LastError, 72);
                            ImGui.TextColored(ImGuiColors.DalamudGrey2, $"· {errSummary}");
                            if (ImGui.IsItemHovered())
                                ImGui.SetTooltip(repo.LastError);
                        }
                    }
                }
            });
        }
        else if (this.failedReposExpanded)
        {
            this.failedReposExpanded = false;
        }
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
