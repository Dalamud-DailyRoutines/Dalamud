using System.Collections.Generic;
using System.Numerics;
using System.Threading;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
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
    private const float CompactDefaultWidth = 640f;
    private const float DefaultDetailWidth = 400f;
    private const float WideUtilityDefaultWidth = 860f;
    private const float MinCompactWidth = 460f;
    private const float MinExpandedWidth = 780f;
    private const float MinManagementWidth = 740f;
    private const float MinListWidth = 340f;
    private const float MinPinnedListWidth = 420f;
    private const float MinDetailWidth = 340f;
    private const float MinUtilityContentWidth = 640f;
    private const float DefaultWindowHeight = 640f;
    private const float MinWindowHeight = 560f;
    private const float MinCompactLayoutHeight = 500f;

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
    private readonly PluginActions pluginActions;
    private readonly SidebarView sidebarView;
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
    private readonly List<RepoStatusDto> failedRepos = [];
    private readonly Action closeDetail;
    private readonly Action searchAllPlugins;
    private readonly Action openRepositories;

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
    private float lastCompactLayoutWidth = CompactDefaultWidth;

    private int selectionResolveDirty;
    private int operationsDirty = 1;
    private IReadOnlyList<PluginOperationSnapshot> cachedOperations = [];
    private IReadOnlyList<PluginCategoryManager.CategoryKind>? lastHighlightedRef;
    private IReadOnlyList<RepoStatusDto>? lastReposRef;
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
            MinimumSize = new Vector2(MinCompactWidth, MinCompactLayoutHeight),
        };

        this.backend = new PluginInstallerBackend(configuration);
        this.backend.StateChanged += this.OnBackendStateChanged;
        this.backend.OperationsChanged += this.OnBackendOperationsChanged;

        this.modalsView = new InstallerModalsView(this.WindowName, this.backend);
        this.pluginActions = new PluginActions(this.backend, this.configuration, this.modalsView);
        this.sidebarView = new SidebarView(this.backend, this.configuration, this.Navigate);
        this.listView = new PluginListView(this.backend, this.imageCache, this.configuration, this.pluginActions);
        this.detailPane = new PluginDetailPane(this.backend, this.imageCache, this.configuration, this.pluginActions);
        this.operationBarView = new OperationBarView(this.backend);
        this.profileManagerWidget = new ProfileManagerWidget(this.backend, this.modalsView.ShowError);
        this.repoManagerView = new RepoManagerView(this.backend);

        this.closeDetail = this.CloseDetailAndRestoreScroll;
        this.searchAllPlugins = this.SearchAllPlugins;
        this.openRepositories = this.OpenToRepositories;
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
        this.Navigate(PluginCategoryManager.GroupKind.Management, PluginCategoryManager.CategoryKind.Repositories);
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
        InstallerText.ClearCache();
        this.backend.RefreshAllRepos(false);
        this.backend.ScanDevPlugins(false);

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
            MinimumSize = new Vector2(MathF.Min(modeMinWidth, maxViewportW), this.configuration.PluginInstallerCompact ? MinCompactLayoutHeight : MinWindowHeight),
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

        this.UpdateFailedRepos(result.Repos);

        InstallerTheme.Refresh(this.configuration.PluginInstallerCompact);

        // 主题的浮层底色可能半透明，菜单与弹窗盖在列表上时须保证可读
        using var popupBackground = ImRaii.PushColor(ImGuiCol.PopupBg, InstallerTheme.Popup);
        this.DrawLayout(result);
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
            this.lastLogicalWidth = currentLogicalSize.X;
            this.UpdateRememberedWidthForMode(desiredMode, currentLogicalSize.X);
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

    private void Navigate(PluginCategoryManager.GroupKind group, PluginCategoryManager.CategoryKind category)
    {
        // 误点当前页面时保留已打开的详情与滚动位置
        if (this.currentGroupKind == group && this.currentCategoryKind == category)
            return;

        this.currentGroupKind = group;
        this.currentCategoryKind = category;
        this.CloseDetail();
        this.listView.ResetScroll();
    }

    private void CloseDetail()
    {
        this.selectedPluginKey = null;
        this.narrowShowingDetail = false;
    }

    private void CloseDetailAndRestoreScroll()
    {
        this.CloseDetail();
        this.listView.RequestRestoreScroll();
    }

    private void SearchAllPlugins()
    {
        this.currentGroupKind = PluginCategoryManager.GroupKind.Available;
        this.currentCategoryKind = PluginCategoryManager.CategoryKind.All;
        this.narrowShowingDetail = false;
        this.listView.ResetScroll();
    }

    /// <summary>
    /// 绘制窗口布局：左侧栏、中部页面、右侧详情面板与底部任务栏。
    /// 侧栏、详情与任务栏的底色铺满到窗口边缘，以底色层次代替分隔线与边框。
    /// </summary>
    private void DrawLayout(PluginListResult result)
    {
        var scale = InstallerTheme.Scale;
        var style = ImGui.GetStyle();
        var drawList = ImGui.GetWindowDrawList();
        var windowPos = ImGui.GetWindowPos();
        var windowSize = ImGui.GetWindowSize();
        var border = style.WindowBorderSize;

        var min = new Vector2(windowPos.X + border, ImGui.GetCursorScreenPos().Y - style.WindowPadding.Y);
        var max = windowPos + windowSize - new Vector2(border);
        var trayHeight = this.operationBarView.Update(this.cachedOperations);
        var bodyBottom = max.Y - trayHeight;

        var isNarrow = GetMaxViewportLogicalWidth(scale) < MinExpandedWidth;

        // 绘制页面时选中项可能被清除，本帧仍按布局时的选中项绘制详情，避免闪现空面板
        var detailKey = this.selectedPluginKey;
        var showDetail = this.IsPluginListPage() && !string.IsNullOrEmpty(detailKey) && !isNarrow;

        // 展开侧栏须为内容保留可用宽度，否则退回图标条并以浮层展示导航
        var logicalWidth = (max.X - min.X) / scale;
        var expandedSidebarWidth = this.sidebarView.MeasureExpandedWidth(result);
        var requiredContentWidth = showDetail ? MinListWidth + MinDetailWidth : this.IsPluginListPage() ? MinPinnedListWidth : MinUtilityContentWidth;
        var sidebarHasRoom = logicalWidth - (expandedSidebarWidth / scale) >= requiredContentWidth;

        // 打开详情会加宽窗口；侧栏沿用打开前的判断，避免随之自动展开而挤窄列表
        if (showDetail)
            sidebarHasRoom &= this.lastCompactLayoutWidth - (expandedSidebarWidth / scale) >= MinPinnedListWidth;
        var sidebarWidth = this.sidebarView.IsExpanded(sidebarHasRoom) ? expandedSidebarWidth : SidebarView.CollapsedWidth * scale;

        var contentLeft = min.X + sidebarWidth;
        var contentWidth = max.X - contentLeft;
        var detailWidth = 0f;
        if (showDetail)
        {
            // 列表保持打开详情前的宽度，避免展开时行内容重新排版
            var listWidth = Math.Clamp((this.lastCompactLayoutWidth * scale) - sidebarWidth, MinListWidth * scale, MathF.Max(MinListWidth * scale, contentWidth - (MinDetailWidth * scale)));
            detailWidth = contentWidth - listWidth;
        }
        else if (this.IsPluginListPage() && !this.appliedOneShotSize && !this.pendingTargetWidth.HasValue && string.IsNullOrEmpty(this.selectedPluginKey))
        {
            this.lastCompactLayoutWidth = logicalWidth;
        }

        var rounding = style.WindowRounding;
        drawList.PushClipRect(min, max, false);
        drawList.AddRectFilled(
            min,
            new Vector2(contentLeft, bodyBottom),
            InstallerTheme.U32(InstallerTheme.Sunken),
            rounding,
            trayHeight > 0f ? ImDrawFlags.RoundCornersNone : ImDrawFlags.RoundCornersBottomLeft);
        if (showDetail)
        {
            drawList.AddRectFilled(
                new Vector2(max.X - detailWidth, min.Y),
                new Vector2(max.X, bodyBottom),
                InstallerTheme.U32(InstallerTheme.Raised),
                rounding,
                trayHeight > 0f ? ImDrawFlags.RoundCornersNone : ImDrawFlags.RoundCornersBottomRight);
        }

        if (trayHeight > 0f)
        {
            drawList.AddRectFilled(
                new Vector2(min.X, bodyBottom),
                max,
                InstallerTheme.U32(InstallerTheme.Control),
                rounding,
                ImDrawFlags.RoundCornersBottom);
        }

        drawList.PopClipRect();

        const ImGuiWindowFlags paneFlags = ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoBackground;
        var inset = 6f * scale;
        using var background = ImRaii.PushColor(ImGuiCol.ChildBg, Vector4.Zero);

        ImGui.SetCursorScreenPos(min + new Vector2(inset, inset + scale));
        using (var sidebar = ImRaii.Child("##XlInstallerNav"u8, new Vector2(sidebarWidth - (inset * 2f), bodyBottom - min.Y - (inset * 2f)), false, paneFlags))
        {
            if (sidebar)
            {
                this.sidebarView.Draw(new SidebarView.SidebarContext(
                    result,
                    this.currentGroupKind,
                    this.currentCategoryKind,
                    this.highlightedCategories,
                    this.failedRepos.Count,
                    sidebarHasRoom,
                    min,
                    max - min,
                    max.Y - min.Y - (OperationBarView.BaseHeight * scale) - (inset * 2f)));
            }
        }

        var gutter = 10f * scale;
        var pageMin = new Vector2(contentLeft + gutter, min.Y + gutter);
        var pageMax = new Vector2(max.X - detailWidth - gutter, bodyBottom - (4f * scale));
        ImGui.SetCursorScreenPos(pageMin);
        using (var page = ImRaii.Child("##XlInstallerContent"u8, Vector2.Max(Vector2.One, pageMax - pageMin), false, paneFlags))
        {
            if (page)
                this.DrawPage(result, isNarrow);
        }

        if (showDetail)
        {
            var padding = 14f * scale;
            var detailMin = new Vector2(max.X - detailWidth + padding, min.Y + gutter);
            ImGui.SetCursorScreenPos(detailMin);
            using var detail = ImRaii.Child("##XlInstallerDetail"u8, new Vector2(max.X - padding + (6f * scale), bodyBottom - (4f * scale)) - detailMin, false, paneFlags);
            if (detail)
                this.detailPane.Draw(detailKey, false, this.closeDetail, this.operationsByPluginKey, this.busyLockKeys);
        }

        if (trayHeight > 0f)
        {
            ImGui.PushClipRect(min, max, false);
            this.operationBarView.Draw(new Vector2(min.X, bodyBottom), new Vector2(max.X - min.X, trayHeight));
            ImGui.PopClipRect();
        }
    }

    private bool IsPluginListPage() =>
        this.currentGroupKind != PluginCategoryManager.GroupKind.Management &&
        this.currentCategoryKind != PluginCategoryManager.CategoryKind.IconTester;

    private void DrawPage(PluginListResult result, bool isNarrow)
    {
        switch (this.currentCategoryKind)
        {
            case PluginCategoryManager.CategoryKind.IconTester:
                this.DrawPageTitle(null);
                using (var scroll = ImRaii.Child("##XlInstallerTesterScroll"u8, new Vector2(-1, -1), false))
                {
                    if (scroll)
                        this.DrawImageTester();
                }

                return;

            case PluginCategoryManager.CategoryKind.PluginProfiles:
                this.profileManagerWidget.Draw();
                return;

            case PluginCategoryManager.CategoryKind.Repositories:
                this.repoManagerView.Draw();
                return;

            case PluginCategoryManager.CategoryKind.PluginChangelogs:
                this.DrawPageTitle(null);
                InstallerWidgets.SearchBox("##changelog_search", "搜索更新日志", ref this.searchText, ImGui.GetContentRegionAvail().X);
                ImGuiHelpers.ScaledDummy(4f);
                using (var scroll = ImRaii.Child("##XlInstallerChangelogScroll"u8, new Vector2(-1, -1), false))
                {
                    if (scroll)
                        this.DrawChangelogList(false, true);
                }

                return;
        }

        if (isNarrow && this.narrowShowingDetail && !string.IsNullOrEmpty(this.selectedPluginKey))
        {
            this.detailPane.Draw(this.selectedPluginKey, true, this.closeDetail, this.operationsByPluginKey, this.busyLockKeys);
            return;
        }

        this.DrawPluginListPage(result);
    }

    private void DrawPluginListPage(PluginListResult result)
    {
        this.DrawPageTitle(result);
        this.DrawListToolbar();
        ImGuiHelpers.ScaledDummy(2f);
        this.DrawNotices(result);

        using var listChild = ImRaii.Child("##XlInstallerListScroll"u8, new Vector2(-1, -1), false);
        if (!listChild)
            return;

        var context = new PluginListContext(
            result,
            this.currentGroupKind,
            this.currentCategoryKind,
            this.searchText,
            this.HasActivePluginFilters(),
            this.configuration.UseSoilPluginManager,
            this.selectedPluginKey,
            this.operationsByPluginKey,
            this.busyLockKeys,
            this.searchAllPlugins,
            this.openRepositories);
        if (this.listView.Draw(in context) is not { } clickedKey)
            return;

        // 再次点击已选中的插件会收起详情
        if (string.Equals(clickedKey, this.selectedPluginKey, StringComparison.Ordinal))
        {
            this.CloseDetail();
        }
        else
        {
            this.selectedPluginKey = clickedKey;
            this.narrowShowingDetail = true;
        }
    }

    /// <summary>
    /// 绘制页面标题；传入列表结果时在右侧提供更新与刷新操作。
    /// </summary>
    private void DrawPageTitle(PluginListResult? result)
    {
        var scale = InstallerTheme.Scale;
        var gap = 4f * scale;
        var start = ImGui.GetCursorScreenPos();
        var width = ImGui.GetContentRegionAvail().X;
        var x = start.X + width;

        void Place(float itemWidth)
        {
            x -= itemWidth;
            ImGui.SetCursorScreenPos(new Vector2(x, start.Y));
            x -= gap;
        }

        if (result != null)
        {
            var isRefreshing = !this.backend.ReposReady;
            Place(InstallerWidgets.IconButtonSize);
            if (InstallerWidgets.IconButton("##refresh", FontAwesomeIcon.Sync, isRefreshing ? "正在刷新仓库" : "刷新仓库并检查更新", enabled: !isRefreshing))
                this.backend.RefreshAllRepos(true);

            if (this.currentGroupKind == PluginCategoryManager.GroupKind.DevTools)
            {
                const string scanLabel = "扫描本地插件";
                Place(InstallerWidgets.GetButtonWidth(scanLabel));
                if (InstallerWidgets.Button("##scan_dev", scanLabel))
                    this.backend.ScanDevPlugins(true);
            }
            else if (this.backend.IsReady && !result.SafeMode)
            {
                this.DrawUpdateAllButton(result, Place);
            }
        }

        var title = this.sidebarView.GetTitle(this.currentGroupKind, this.currentCategoryKind) ?? string.Empty;
        var count = result == null ? null : SidebarView.GetCount(result, this.currentGroupKind, this.currentCategoryKind);
        ImGui.SetCursorScreenPos(start);
        InstallerWidgets.PageTitle(title, count?.ToString(), MathF.Max(1f, x - start.X));
        ImGuiHelpers.ScaledDummy(2f);
    }

    private void DrawUpdateAllButton(PluginListResult result, Action<float> place)
    {
        if (this.backend.IsCheckingUpdatesAll)
        {
            const string checkingLabel = "正在检查更新";
            place(InstallerWidgets.GetButtonWidth(checkingLabel));
            InstallerWidgets.Button("##checking_updates", checkingLabel, enabled: false);
            return;
        }

        if (result.ReadyUpdatableCount <= 0)
            return;

        var label = $"全部更新 ({result.ReadyUpdatableCount})";
        place(InstallerWidgets.GetButtonWidth(label));
        if (InstallerWidgets.Button("##update_all", label, ButtonKind.Primary))
            this.pluginActions.Report(this.backend.SubmitUpdateAll(this.configuration.UpdateDisabledPluginsOnManualUpdate));
    }

    private void DrawListToolbar()
    {
        const string filterPopupId = "##filter_popup";
        var scale = InstallerTheme.Scale;
        var gap = 6f * scale;
        var width = ImGui.GetContentRegionAvail().X;
        var sortWidth = this.GetSortSelectorWidth();
        var searchWidth = MathF.Max(80f * scale, width - sortWidth - (InstallerWidgets.IconButtonSize * 2f) - (gap * 3f));

        if (InstallerWidgets.SearchBox("##plugin_search", "搜索插件", ref this.searchText, searchWidth))
        {
            this.narrowShowingDetail = false;
            this.listView.ResetScroll();
        }

        ImGui.SameLine(0f, gap);
        this.DrawPluginSortSelector(sortWidth);

        ImGui.SameLine(0f, gap);
        var filterActive = this.HasActivePluginFilters();
        if (InstallerWidgets.IconButton("##filter", FontAwesomeIcon.Filter, filterActive ? "筛选（已启用）" : "筛选", selected: filterActive, filled: true))
            ImGui.OpenPopup(filterPopupId);

        var popupPos = new Vector2(ImGui.GetItemRectMax().X, ImGui.GetItemRectMax().Y + (4f * scale));
        ImGui.SetNextWindowPos(popupPos, ImGuiCond.Appearing, new Vector2(1f, 0f));
        using (InstallerWidgets.PushMenuStyle())
        using (var popup = ImRaii.Popup(filterPopupId, ImGuiWindowFlags.AlwaysAutoResize))
        {
            if (popup)
                this.DrawPluginFilterPopup();
        }

        ImGui.SameLine(0f, gap);
        var grouped = this.configuration.UseSoilPluginManager;
        if (InstallerWidgets.IconButton("##group_by_repo", FontAwesomeIcon.LayerGroup, grouped ? "按仓库分组：开" : "按仓库分组：关", selected: grouped, filled: true))
        {
            this.configuration.UseSoilPluginManager = !grouped;
            this.configuration.QueueSave();
            this.listView.ResetScroll();
        }
    }

    private float GetSortSelectorWidth()
    {
        var textWidth = 0f;
        foreach (var option in SortOptions)
            textWidth = MathF.Max(textWidth, ImGui.CalcTextSize(option.Label).X);
        return textWidth + InstallerTheme.ControlHeight + (14f * InstallerTheme.Scale);
    }

    private void DrawPluginSortSelector(float width)
    {
        var current = Array.Find(SortOptions, option => option.Kind == this.sortKind).Label;
        ImGui.SetNextItemWidth(width);
        using var padding = InstallerWidgets.PushInputStyle();
        using var colors = InstallerWidgets.PushInputColors();
        using var combo = ImRaii.Combo("##plugin_sort", current);
        if (!combo)
        {
            InstallerWidgets.Tooltip("排序方式");
            return;
        }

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
        var isDevPage = this.IsInstalledDevPluginsCategory();
        var installedLocked = this.currentGroupKind == PluginCategoryManager.GroupKind.Installed || isDevPage;
        var includeInstalled = installedLocked || this.showInstalledPlugins;
        var includeUnsupported = isDevPage || this.showUnsupportedPlugins;
        var changed = false;

        using (InstallerWidgets.PushInputColors())
        {
            using (ImRaii.Disabled(installedLocked))
            {
                if (ImGui.Checkbox("包含已安装插件", ref includeInstalled))
                {
                    this.showInstalledPlugins = includeInstalled;
                    changed = true;
                }
            }

            using (ImRaii.Disabled(isDevPage))
            {
                if (ImGui.Checkbox("包含不兼容插件", ref includeUnsupported))
                {
                    this.showUnsupportedPlugins = includeUnsupported;
                    changed = true;
                }
            }
        }

        if (this.HasActivePluginFilters() && InstallerWidgets.Button("##reset_filters", "重置筛选", ButtonKind.Ghost))
        {
            this.showInstalledPlugins = true;
            this.showUnsupportedPlugins = false;
            changed = true;
        }

        if (changed)
            this.listView.ResetScroll();
    }

    /// <summary>
    /// 绘制列表上方的提示条；均不阻塞已就绪的内容。
    /// </summary>
    private void DrawNotices(PluginListResult result)
    {
        // 尚无内容时由空状态说明加载进度，仅在加载过久时额外提示
        var isStuck = DateTime.Now - this.timeLoaded > TimeSpan.FromSeconds(30);
        if (!this.backend.IsReady && (isStuck || result.Rows.Count > 0))
        {
            var clicked = InstallerWidgets.Notice(
                "##loading",
                isStuck ? NoticeTone.Warning : NoticeTone.Info,
                isStuck ? "加载时间过长，可能有插件阻止了加载" : "正在加载插件与仓库",
                new NoticeAction(isStuck ? "以安全模式重启游戏" : null));
            if (clicked == 0)
            {
                this.configuration.PluginSafeMode = true;
                this.configuration.ForceSave();
                Dalamud.RestartGame();
            }

            ImGuiHelpers.ScaledDummy(4f);
        }

        if (result.SafeMode)
        {
            InstallerWidgets.Notice("##safe_mode", NoticeTone.Warning, "安全模式：插件均未加载。请在“已安装”中删除问题插件，然后重启游戏。");
            ImGuiHelpers.ScaledDummy(4f);
        }

        if (!string.IsNullOrEmpty(result.StaleDalamudNewVersion))
        {
            InstallerWidgets.Notice(
                "##stale_dalamud",
                NoticeTone.Warning,
                $"Dalamud {result.StaleDalamudNewVersion} 已可用（当前 {Versioning.GetScmVersion()}），重启游戏后生效");
            ImGuiHelpers.ScaledDummy(4f);
        }

        this.DrawFailedReposNotice();
    }

    private void DrawFailedReposNotice()
    {
        if (this.failedRepos.Count == 0)
            return;

        var isRetrying = this.failedRepos.Exists(repo => this.retryingRepoUrls.Contains(repo.RepoUrl));
        var first = this.failedRepos[0];
        var text = this.failedRepos.Count == 1
            ? $"{first.DisplayName} 刷新失败"
            : $"{this.failedRepos.Count} 个仓库刷新失败";
        if (this.failedRepos.TrueForAll(repo => repo.LastSuccessUtc.HasValue))
            text += "，正在显示上次的数据";

        var clicked = InstallerWidgets.Notice(
            "##failed_repos",
            NoticeTone.Error,
            text,
            new NoticeAction(isRetrying ? "正在重试" : "重试", !isRetrying),
            new NoticeAction("查看"));
        if (clicked == 0)
        {
            foreach (var repo in this.failedRepos)
                this.retryingRepoUrls.Add(repo.RepoUrl);
            this.backend.RetryAllFailedRepos();
        }
        else if (clicked == 1)
        {
            this.OpenToRepositories();
        }

        ImGuiHelpers.ScaledDummy(4f);
    }

    private void UpdateFailedRepos(IReadOnlyList<RepoStatusDto> repos)
    {
        if (ReferenceEquals(this.lastReposRef, repos))
            return;

        this.lastReposRef = repos;
        this.failedRepos.Clear();
        for (var i = 0; i < repos.Count; i++)
        {
            if (repos[i].State == PluginRepositoryState.Fail)
                this.failedRepos.Add(repos[i]);
        }
    }
}
