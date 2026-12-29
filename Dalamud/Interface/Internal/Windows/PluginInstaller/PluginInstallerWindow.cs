using System.Collections.Generic;
using System.Numerics;
using System.Threading;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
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
    private enum WindowWidthMode
    {
        CompactList,
        ExpandedDetail,
        WideUtility
    }

    private static readonly ModuleLog Log = ModuleLog.Create<PluginInstallerWindow>();

    private readonly PluginImageCache       imageCache;
    private readonly DalamudConfiguration   configuration;
    private readonly PluginInstallerBackend backend;
    private readonly InstallerModalsView    modalsView;
    private readonly PluginActions          pluginActions;
    private readonly SidebarView            sidebarView;
    private readonly PluginListView         listView;
    private readonly PluginDetailPane       detailPane;
    private readonly OperationBarView       operationBarView;
    private readonly ProfileManagerWidget   profileManagerWidget;
    private readonly RepoManagerView        repoManagerView;
    private readonly DateTime               timeLoaded;

    private readonly Dictionary<string, PluginOperationSnapshot> operationsByPluginKey = new(StringComparer.Ordinal);
    private readonly HashSet<string>                             busyLockKeys          = new(StringComparer.Ordinal);
    private readonly HashSet<PluginCategoryManager.CategoryKind> highlightedCategories = [];
    private readonly HashSet<string>                             retryingRepoURLs      = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<RepoStatus>                            failedRepos           = [];
    private readonly InstallerTransition                         windowWidth           = new(0.2f, COMPACT_DEFAULT_WIDTH);
    private readonly InstallerTransition                         detailFade            = new(0.16f, 1f);
    private readonly InstallerTransition                         pageFade              = new(0.16f, 1f);
    private readonly Action                                      closeDetail;
    private readonly Action                                      searchAllPlugins;
    private readonly Action                                      openRepositories;

    private PluginCategoryManager.GroupKind    currentGroupKind    = PluginCategoryManager.GroupKind.Available;
    private PluginCategoryManager.CategoryKind currentCategoryKind = PluginCategoryManager.CategoryKind.All;
    private string                             searchText          = string.Empty;
    private bool                               isSearchTextPrefilled;
    private PluginSortKind                     sortKind             = PluginSortKind.Alphabetical;
    private bool                               showInstalledPlugins = true;
    private bool                               showUnsupportedPlugins;
    private string?                            selectedPluginKey;
    private bool                               narrowShowingDetail;
    private bool                               hasInitializedWindowMode;
    private WindowWidthMode                    lastWindowMode             = WindowWidthMode.CompactList;
    private float                              rememberedCompactWidth     = COMPACT_DEFAULT_WIDTH;
    private float                              rememberedDetailDelta      = DEFAULT_DETAIL_WIDTH;
    private float                              rememberedWideUtilityWidth = WIDE_UTILITY_DEFAULT_WIDTH;
    private float                              lastLogicalWidth           = COMPACT_DEFAULT_WIDTH;
    private float                              lastLogicalHeight          = DEFAULT_WINDOW_HEIGHT;
    private bool                               hasForcedSize;
    private bool                               isDocked;
    private float                              lastCompactLayoutWidth = COMPACT_DEFAULT_WIDTH;

    // 收起期间详情已取消选中，仍按关闭前的内容与宽度绘制到窗口收窄为止
    private string?  shownDetailKey;
    private float    shownDetailWidth;
    private PageKey? shownPage;

    private int                                                selectionResolveDirty;
    private int                                                operationsDirty  = 1;
    private IReadOnlyList<PluginOperationSnapshot>             cachedOperations = [];
    private IReadOnlyList<PluginCategoryManager.CategoryKind>? lastHighlightedRef;
    private IReadOnlyList<RepoStatus>?                         lastReposRef;
    private bool                                               disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginInstallerWindow"/> class.
    /// </summary>
    /// <param name="imageCache">An instance of <see cref="PluginImageCache"/> class.</param>
    /// <param name="configuration">An instance of <see cref="DalamudConfiguration"/>.</param>
    public PluginInstallerWindow
    (
        PluginImageCache     imageCache,
        DalamudConfiguration configuration
    )
        : base("插件安装器###XlPluginInstaller", ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse)
    {
        this.IsOpen        = true;
        this.imageCache    = imageCache;
        this.configuration = configuration;

        this.Size          = new Vector2(COMPACT_DEFAULT_WIDTH, DEFAULT_WINDOW_HEIGHT);
        this.SizeCondition = ImGuiCond.FirstUseEver;
        this.SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2(MIN_COMPACT_WIDTH, MIN_COMPACT_LAYOUT_HEIGHT)
        };

        this.backend                   =  new PluginInstallerBackend(configuration);
        this.backend.StateChanged      += this.OnBackendStateChanged;
        this.backend.OperationsChanged += this.OnBackendOperationsChanged;

        this.modalsView = new InstallerModalsView(this.WindowName, this.backend.Operations);
        this.pluginActions = new PluginActions
        (
            this.backend.Operations,
            this.backend.Catalog,
            this.backend.Preferences,
            this.backend.Host,
            this.backend.Profiles,
            this.configuration,
            this.modalsView
        );
        this.sidebarView = new SidebarView(this.backend.Catalog, this.configuration, this.Navigate);
        this.listView = new PluginListView
        (
            this.backend.Catalog,
            this.backend.Operations,
            this.backend.Repos,
            this.backend.Host,
            this.backend.Profiles,
            this.imageCache,
            this.configuration,
            this.pluginActions
        );
        this.detailPane = new PluginDetailPane
        (
            this.backend.Catalog,
            this.backend.Operations,
            this.backend.Preferences,
            this.backend.Host,
            this.imageCache,
            this.configuration,
            this.pluginActions
        );
        this.operationBarView     = new OperationBarView(this.backend.Operations);
        this.profileManagerWidget = new ProfileManagerWidget(this.backend.Profiles, this.modalsView.ShowError);
        this.repoManagerView      = new RepoManagerView(this.backend.Repos);

        this.closeDetail      = this.CloseDetailAndRestoreScroll;
        this.searchAllPlugins = this.SearchAllPlugins;
        this.openRepositories = this.OpenToRepositories;
        this.timeLoaded       = DateTime.Now;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed                  =  true;
        this.backend.StateChanged      -= this.OnBackendStateChanged;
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
            this.searchText            = text;
            this.narrowShowingDetail   = false;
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
        this.backend.Repos.RefreshAllRepos(false);
        this.backend.Host.ScanDevPlugins(false);

        if (!this.isSearchTextPrefilled)
            this.ClearSearch();

        this.backend.Operations.ResetRecentUpdateResults();
        this.profileManagerWidget.Reset();
        this.repoManagerView.Reset();
        this.backend.Changelogs.CheckDalamudUpdateAsync();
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

        // 二者可能改变窗口宽度模式，须先于宽度计算
        this.ResolveSelectionIfDirty();
        this.EnsureValidCategorySelection();

        var scale        = ImGuiHelpers.GlobalScale;
        var maxViewportW = GetMaxViewportLogicalWidth(scale);
        var desiredMode  = this.GetDesiredWidthMode();
        var modeMinWidth = desiredMode switch
        {
            WindowWidthMode.ExpandedDetail => MIN_EXPANDED_WIDTH,
            WindowWidthMode.WideUtility    => MIN_MANAGEMENT_WIDTH,
            _                              => MIN_COMPACT_WIDTH
        };
        modeMinWidth = MathF.Min(modeMinWidth, maxViewportW);

        if (this.hasInitializedWindowMode && desiredMode != this.lastWindowMode)
        {
            var target = Math.Clamp(this.ComputeTransitionTargetWidth(this.lastWindowMode, desiredMode, this.lastLogicalWidth), modeMinWidth, maxViewportW);
            var current = this.windowWidth.IsRunning ?
                              this.windowWidth.Value :
                              this.lastLogicalWidth;
            this.lastWindowMode = desiredMode;

            // 停靠时宽度由停靠区域决定
            if (!this.isDocked)
            {
                this.lastLogicalWidth = target;
                this.windowWidth.Start(current, target);
            }
        }

        if (this.windowWidth.IsRunning)
        {
            var width = this.windowWidth.Advance();
            var height = this.lastLogicalHeight > 100f ?
                             this.lastLogicalHeight :
                             DEFAULT_WINDOW_HEIGHT;
            modeMinWidth = MathF.Min(modeMinWidth, width);

            // ImGui 会对窗口尺寸向下取整，略微抬高以免浮点误差使窗口在反复开关后逐渐缩小
            this.Size          = new Vector2(ToPixels(width, scale) + 0.1f, ToPixels(height, scale) + 0.1f) / scale;
            this.SizeCondition = ImGuiCond.Always;
            this.hasForcedSize = true;
        }
        else if (this.hasForcedSize)
        {
            this.Size          = null;
            this.SizeCondition = ImGuiCond.None;
            this.hasForcedSize = false;
        }

        this.SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2
            (
                modeMinWidth,
                this.configuration.PluginInstallerCompact ?
                    MIN_COMPACT_LAYOUT_HEIGHT :
                    MIN_WINDOW_HEIGHT
            )
        };
    }

    /// <inheritdoc/>
    public override void Draw()
    {
        if (this.disposed)
            return;

        this.imageCache.ProcessPendingDisposals();

        this.isDocked = ImGui.IsWindowDocked();
        this.SyncWindowSizeMemory();

        var query = new PluginListQuery
        (
            this.currentGroupKind,
            this.currentCategoryKind,
            this.searchText,
            this.sortKind,
            this.showInstalledPlugins,
            this.showUnsupportedPlugins,
            this.configuration.UseSoilPluginManager
        );
        var result = this.backend.Catalog.QueryPlugins(in query);
        this.UpdateHighlightedCategories(result.HighlightedCategories);

        this.RefreshOperationsIfDirty();

        if (this.backend.Repos.ReposReady && this.retryingRepoURLs.Count > 0)
            this.retryingRepoURLs.Clear();

        this.UpdateFailedRepos(result.Repos);

        InstallerTheme.Refresh(this.configuration.PluginInstallerCompact);

        // 主题的浮层底色可能半透明，菜单与弹窗盖在列表上时须保证可读
        using var popupBackground = ImRaii.PushColor(ImGuiCol.PopupBg, InstallerTheme.Popup);
        this.DrawLayout(result);
        this.modalsView.Draw();
    }

    private void OnBackendStateChanged(InstallerStateChangeKind changeKind)
    {
        if ((changeKind & InstallerStateChangeKind.Catalog) != 0)
            Interlocked.Exchange(ref this.selectionResolveDirty, 1);
    }

    private void OnBackendOperationsChanged() => Interlocked.Exchange(ref this.operationsDirty, 1);

    private void ClearSearch()
    {
        this.searchText          = string.Empty;
        this.narrowShowingDetail = false;
        this.listView.ResetScroll();
    }

    private void SetOpenPage(PluginInstallerOpenKind kind)
    {
        switch (kind)
        {
            case PluginInstallerOpenKind.AllPlugins:
                this.currentGroupKind    = PluginCategoryManager.GroupKind.Available;
                this.currentCategoryKind = PluginCategoryManager.CategoryKind.All;
                break;
            case PluginInstallerOpenKind.InstalledPlugins:
                this.currentGroupKind    = PluginCategoryManager.GroupKind.Installed;
                this.currentCategoryKind = PluginCategoryManager.CategoryKind.All;
                break;
            case PluginInstallerOpenKind.UpdateablePlugins:
                this.currentGroupKind    = PluginCategoryManager.GroupKind.Installed;
                this.currentCategoryKind = PluginCategoryManager.CategoryKind.UpdateablePlugins;
                break;
            case PluginInstallerOpenKind.Changelogs:
            case PluginInstallerOpenKind.DalamudChangelogs:
                this.currentGroupKind    = PluginCategoryManager.GroupKind.Management;
                this.currentCategoryKind = PluginCategoryManager.CategoryKind.PluginChangelogs;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
        }

        this.selectedPluginKey   = null;
        this.narrowShowingDetail = false;
        this.listView.ResetScroll();
    }

    private WindowWidthMode GetDesiredWidthMode() => (this.currentGroupKind, this.currentCategoryKind) switch
    {
        (PluginCategoryManager.GroupKind.Management, _)                                           => WindowWidthMode.WideUtility,
        (PluginCategoryManager.GroupKind.DevTools, PluginCategoryManager.CategoryKind.IconTester) => WindowWidthMode.WideUtility,
        _ when !string.IsNullOrEmpty(this.selectedPluginKey)                                      => WindowWidthMode.ExpandedDetail,
        _                                                                                         => WindowWidthMode.CompactList
    };

    private static float GetMaxViewportLogicalWidth(float scale)
    {
        var vpWidth = ImGuiHelpers.MainViewport.WorkSize.X;
        if (vpWidth <= 1f)
            vpWidth = ImGui.GetIO().DisplaySize.X;

        var logicalVp = scale > 0f ?
                            vpWidth / scale :
                            vpWidth;
        return MathF.Max(400f, logicalVp - 20f);
    }

    private static float ToPixels(float logicalLength, float scale) => MathF.Round(logicalLength * scale);

    private float ComputeTransitionTargetWidth(WindowWidthMode fromMode, WindowWidthMode toMode, float currentLogicalWidth) => (fromMode, toMode) switch
    {
        (WindowWidthMode.CompactList, WindowWidthMode.ExpandedDetail) => this.rememberedCompactWidth + this.rememberedDetailDelta,
        (WindowWidthMode.ExpandedDetail, WindowWidthMode.CompactList) => this.rememberedCompactWidth,
        (WindowWidthMode.CompactList, WindowWidthMode.WideUtility)    => MathF.Max(currentLogicalWidth, this.rememberedWideUtilityWidth),
        (WindowWidthMode.WideUtility, WindowWidthMode.CompactList)    => this.rememberedCompactWidth,
        (WindowWidthMode.WideUtility, WindowWidthMode.ExpandedDetail) => MathF.Max(this.rememberedCompactWidth + this.rememberedDetailDelta, MIN_EXPANDED_WIDTH),
        (WindowWidthMode.ExpandedDetail, WindowWidthMode.WideUtility) => MathF.Max(currentLogicalWidth,                                      MIN_MANAGEMENT_WIDTH),
        _                                                             => currentLogicalWidth
    };

    private void SyncWindowSizeMemory()
    {
        if (this.hasForcedSize)
            return;

        var scale = ImGuiHelpers.GlobalScale;
        var currentLogicalSize = scale > 0f ?
                                     ImGui.GetWindowSize() / scale :
                                     ImGui.GetWindowSize();
        if (currentLogicalSize.X <= 100f || currentLogicalSize.Y <= 100f)
            return;

        var desiredMode = this.GetDesiredWidthMode();

        if (!this.hasInitializedWindowMode)
        {
            this.hasInitializedWindowMode = true;
            this.lastWindowMode           = desiredMode;
            this.lastLogicalHeight        = currentLogicalSize.Y;
            this.lastLogicalWidth         = currentLogicalSize.X;
            this.UpdateRememberedWidthForMode(desiredMode, currentLogicalSize.X);
            return;
        }

        if (desiredMode != this.lastWindowMode)
            return;

        this.lastLogicalWidth  = currentLogicalSize.X;
        this.lastLogicalHeight = currentLogicalSize.Y;
        this.UpdateRememberedWidthForMode(this.lastWindowMode, currentLogicalSize.X);
    }

    private void UpdateRememberedWidthForMode(WindowWidthMode mode, float logicalWidth)
    {
        switch (mode)
        {
            case WindowWidthMode.CompactList:
                this.rememberedCompactWidth = MathF.Max(MIN_COMPACT_WIDTH, logicalWidth);
                break;
            case WindowWidthMode.ExpandedDetail:
                this.rememberedDetailDelta = Math.Clamp(logicalWidth - this.rememberedCompactWidth, 360f, 800f);
                break;
            case WindowWidthMode.WideUtility:
                this.rememberedWideUtilityWidth = MathF.Max(MIN_MANAGEMENT_WIDTH, logicalWidth);
                break;
        }
    }

    private bool IsInstalledDevPluginsCategory() =>
        this.currentGroupKind    == PluginCategoryManager.GroupKind.DevTools &&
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

        var resolved = this.backend.Catalog.ResolvePluginKeyAfterCatalogChange(this.selectedPluginKey);

        if (!string.Equals(resolved, this.selectedPluginKey, StringComparison.Ordinal))
        {
            // 插件键变化时详情仍是同一个插件，不重新淡入；插件消失时详情只留底色收起
            this.shownDetailKey    = resolved;
            this.selectedPluginKey = resolved;
            if (string.IsNullOrEmpty(resolved))
                this.narrowShowingDetail = false;
            this.backend.Catalog.InvalidateDetail();
        }
    }

    private void EnsureValidCategorySelection()
    {
        if (this.currentGroupKind      == PluginCategoryManager.GroupKind.DevTools &&
            this.configuration.DevMode != true)
        {
            this.currentGroupKind    = PluginCategoryManager.GroupKind.Installed;
            this.currentCategoryKind = PluginCategoryManager.CategoryKind.All;
        }

        if (!this.backend.Catalog.IsSelectionValid(this.currentGroupKind, this.currentCategoryKind))
            this.currentCategoryKind = this.backend.Catalog.GetDefaultCategory(this.currentGroupKind);
    }

    private void UpdateHighlightedCategories(IReadOnlyList<PluginCategoryManager.CategoryKind> source)
    {
        if (ReferenceEquals(this.lastHighlightedRef, source))
            return;

        this.lastHighlightedRef = source;
        this.highlightedCategories.Clear();
        foreach (var category in source)
            this.highlightedCategories.Add(category);
    }

    private void RefreshOperationsIfDirty()
    {
        if (Interlocked.Exchange(ref this.operationsDirty, 0) == 0)
            return;

        var operations = this.backend.Operations.GetOperations();
        this.cachedOperations = operations;
        this.operationsByPluginKey.Clear();
        this.busyLockKeys.Clear();

        foreach (var candidate in operations)
        {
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

            if ((candidateActive                   && !existingActive) ||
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

        this.currentGroupKind    = group;
        this.currentCategoryKind = category;
        this.CloseDetail();
        this.listView.ResetScroll();
    }

    private void CloseDetail()
    {
        this.selectedPluginKey   = null;
        this.narrowShowingDetail = false;
    }

    private void CloseDetailAndRestoreScroll()
    {
        this.CloseDetail();
        this.listView.RequestRestoreScroll();
    }

    private void SearchAllPlugins()
    {
        this.currentGroupKind    = PluginCategoryManager.GroupKind.Available;
        this.currentCategoryKind = PluginCategoryManager.CategoryKind.All;
        this.narrowShowingDetail = false;
        this.listView.ResetScroll();
    }

    /// <summary>
    /// 绘制窗口布局：左侧栏、中部页面、右侧详情面板与底部任务栏。
    /// 侧栏、详情与任务栏的底色铺满到窗口边缘，以底色层次代替分隔线与边框。
    /// <para>
    /// 过渡期间各区域始终按过渡结束后的宽度排版，只移动位置与裁剪范围，因此文字不会逐帧重新省略。
    /// </para>
    /// </summary>
    private void DrawLayout(PluginListResult result)
    {
        var scale      = InstallerTheme.Scale;
        var style      = ImGui.GetStyle();
        var drawList   = ImGui.GetWindowDrawList();
        var windowPos  = ImGui.GetWindowPos();
        var windowSize = ImGui.GetWindowSize();
        var border     = style.WindowBorderSize;

        var min        = new Vector2(windowPos.X + border, ImGui.GetCursorScreenPos().Y - style.WindowPadding.Y);
        var max        = windowPos + windowSize - new Vector2(border);
        var trayHeight = this.operationBarView.Update(this.cachedOperations);
        var bodyBottom = max.Y - trayHeight;

        var isNarrow = GetMaxViewportLogicalWidth(scale) < MIN_EXPANDED_WIDTH;

        // 绘制页面时选中项可能被清除，本帧仍按布局时的选中项绘制详情，避免闪现空面板
        var detailKey  = this.selectedPluginKey;
        var showDetail = this.IsPluginListPage() && !string.IsNullOrEmpty(detailKey) && !isNarrow;

        var isResizing = this.windowWidth.IsRunning && !this.isDocked;
        var layoutRight = isResizing ?
                              windowPos.X + ToPixels(this.windowWidth.Target, scale) - border :
                              max.X;

        // 展开侧栏须为内容保留可用宽度，否则退回图标条并以浮层展示导航
        var   logicalWidth         = (layoutRight - min.X) / scale;
        var   expandedSidebarWidth = this.sidebarView.MeasureExpandedWidth(result);
        float requiredContentWidth;
        if (showDetail)
            requiredContentWidth = MIN_LIST_WIDTH + MIN_DETAIL_WIDTH;
        else if (this.IsPluginListPage())
            requiredContentWidth = MIN_PINNED_LIST_WIDTH;
        else
            requiredContentWidth = MIN_UTILITY_CONTENT_WIDTH;
        var sidebarHasRoom = logicalWidth - (expandedSidebarWidth / scale) >= requiredContentWidth;

        // 打开详情会加宽窗口；侧栏沿用打开前的判断，避免随之自动展开而挤窄列表
        if (showDetail)
            sidebarHasRoom &= this.lastCompactLayoutWidth - (expandedSidebarWidth / scale) >= MIN_PINNED_LIST_WIDTH;
        var sidebarWidth        = this.sidebarView.GetSettledWidth(sidebarHasRoom);
        var visibleSidebarWidth = this.sidebarView.UpdateVisibleWidth(sidebarHasRoom);

        var contentLeft  = min.X       + visibleSidebarWidth;
        var contentWidth = layoutRight - min.X - sidebarWidth;
        var detailWidth  = 0f;

        if (showDetail)
        {
            // 列表保持打开详情前的宽度，避免展开时行内容重新排版
            var listWidth = Math.Clamp
            (
                (this.lastCompactLayoutWidth * scale) - sidebarWidth,
                MIN_LIST_WIDTH * scale,
                MathF.Max(MIN_LIST_WIDTH * scale, contentWidth - (MIN_DETAIL_WIDTH * scale))
            );
            detailWidth = contentWidth - listWidth;
        }
        else if (this.IsPluginListPage() && !this.hasForcedSize && string.IsNullOrEmpty(this.selectedPluginKey))
        {
            this.lastCompactLayoutWidth = logicalWidth;
        }

        if (showDetail)
        {
            if (!string.Equals(this.shownDetailKey, detailKey, StringComparison.Ordinal))
                this.detailFade.Start(0f, 1f);
            this.shownDetailKey   = detailKey;
            this.shownDetailWidth = detailWidth;
        }
        else if (!isResizing || !this.IsPluginListPage())
        {
            this.shownDetailKey   = null;
            this.shownDetailWidth = 0f;
        }

        var detailAlpha = showDetail ?
                              this.detailFade.Advance() :
                              1f - this.windowWidth.Progress;
        var detailLeft  = layoutRight - detailWidth;
        var detailRight = detailLeft  + this.shownDetailWidth;

        var rounding = style.WindowRounding;
        drawList.PushClipRect(min, max, false);
        drawList.AddRectFilled
        (
            min,
            new Vector2(contentLeft, bodyBottom),
            InstallerTheme.U32(InstallerTheme.Sunken),
            rounding,
            trayHeight > 0f ?
                ImDrawFlags.RoundCornersNone :
                ImDrawFlags.RoundCornersBottomLeft
        );

        if (this.shownDetailWidth > 0f && detailLeft < max.X)
        {
            drawList.AddRectFilled
            (
                min with
                {
                    X = detailLeft
                },
                max with
                {
                    Y = bodyBottom
                },
                InstallerTheme.U32(InstallerTheme.Raised),
                rounding,
                trayHeight > 0f ?
                    ImDrawFlags.RoundCornersNone :
                    ImDrawFlags.RoundCornersBottomRight
            );
        }

        if (trayHeight > 0f)
        {
            drawList.AddRectFilled
            (
                min with
                {
                    Y = bodyBottom
                },
                max,
                InstallerTheme.U32(InstallerTheme.Control),
                rounding,
                ImDrawFlags.RoundCornersBottom
            );
        }

        drawList.PopClipRect();

        const ImGuiWindowFlags PANE_FLAGS = ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoBackground;
        var                    inset      = 6f * scale;
        using var              background = ImRaii.PushColor(ImGuiCol.ChildBg, Vector4.Zero);

        var sidebarLayoutWidth = this.sidebarView.IsCollapsed ?
                                     visibleSidebarWidth :
                                     expandedSidebarWidth;
        ImGui.SetCursorScreenPos(min + new Vector2(inset, inset + scale));
        ImGui.PushClipRect(min, new Vector2(contentLeft, bodyBottom), true);

        using (var sidebar = ImRaii.Child
                   ("##XlInstallerNav"u8, new Vector2(sidebarLayoutWidth - (inset * 2f), bodyBottom - min.Y - (inset * 2f)), false, PANE_FLAGS))
        {
            if (sidebar)
            {
                this.sidebarView.Draw
                (
                    new SidebarView.SidebarContext
                    (
                        result,
                        this.currentGroupKind,
                        this.currentCategoryKind,
                        this.highlightedCategories,
                        this.failedRepos.Count,
                        sidebarHasRoom,
                        min,
                        max   - min,
                        max.Y - min.Y - (OperationBarView.BASE_HEIGHT * scale) - (inset * 2f)
                    )
                );
            }
        }

        ImGui.PopClipRect();

        // 侧栏中的点击可能刚切换了页面，在此判断才能从新页面的第一帧开始淡入
        var currentPage = new PageKey(this.currentGroupKind, this.currentCategoryKind, isNarrow && this.narrowShowingDetail);
        if (this.shownPage is { } previousPage && previousPage != currentPage)
            this.pageFade.Start(0f, 1f);
        this.shownPage = currentPage;

        var gutter   = 10f * scale;
        var pageMin  = new Vector2(contentLeft  + gutter, min.Y + gutter);
        var pageSize = new Vector2(contentWidth - detailWidth   - (gutter * 2f), bodyBottom - (4f * scale) - pageMin.Y);
        ImGui.SetCursorScreenPos(pageMin);
        ImGui.PushClipRect
        (
            min with
            {
                X = contentLeft
            },
            new Vector2(detailLeft, bodyBottom),
            true
        );

        using (InstallerWidgets.PushAlpha(this.pageFade.Advance()))
        using (var page = ImRaii.Child("##XlInstallerContent"u8, Vector2.Max(Vector2.One, pageSize), false, PANE_FLAGS))
        {
            if (page)
                this.DrawPage(result, isNarrow);
        }

        ImGui.PopClipRect();

        if (!string.IsNullOrEmpty(this.shownDetailKey) && this.shownDetailWidth > 0f)
        {
            var padding   = 14f * scale;
            var detailMin = new Vector2(detailLeft + padding, min.Y + gutter);
            ImGui.SetCursorScreenPos(detailMin);
            using var alpha = InstallerWidgets.PushAlpha(detailAlpha);
            using var detail = ImRaii.Child
                ("##XlInstallerDetail"u8, new Vector2(detailRight - padding + (6f * scale), bodyBottom - (4f * scale)) - detailMin, false, PANE_FLAGS);
            if (detail)
                this.detailPane.Draw(this.shownDetailKey, false, this.closeDetail, this.operationsByPluginKey, this.busyLockKeys);
        }

        if (trayHeight > 0f)
        {
            ImGui.PushClipRect(min, max, false);
            this.operationBarView.Draw
            (
                min with
                {
                    Y = bodyBottom
                },
                max.X - min.X
            );
            ImGui.PopClipRect();
        }
    }

    private bool IsPluginListPage() =>
        this.currentGroupKind    != PluginCategoryManager.GroupKind.Management &&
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

        var context = new PluginListContext
        (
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
            this.openRepositories
        );
        if (this.listView.Draw(in context) is not { } clickedKey)
            return;

        // 再次点击已选中的插件会收起详情
        if (string.Equals(clickedKey, this.selectedPluginKey, StringComparison.Ordinal))
        {
            this.CloseDetail();
        }
        else
        {
            this.selectedPluginKey   = clickedKey;
            this.narrowShowingDetail = true;
        }
    }

    /// <summary>
    /// 绘制页面标题；传入列表结果时在右侧提供更新与刷新操作。
    /// </summary>
    private void DrawPageTitle(PluginListResult? result)
    {
        var scale = InstallerTheme.Scale;
        var gap   = 4f * scale;
        var start = ImGui.GetCursorScreenPos();
        var width = ImGui.GetContentRegionAvail().X;
        var x     = start.X + width;

        if (result != null)
        {
            var isRefreshing = !this.backend.Repos.ReposReady;
            Place(InstallerWidgets.IconButtonSize);
            if (InstallerWidgets.IconButton
                (
                    "##refresh",
                    FontAwesomeIcon.Sync,
                    isRefreshing ?
                        "正在刷新仓库" :
                        "刷新仓库并检查更新",
                    enabled: !isRefreshing
                ))
                this.backend.Repos.RefreshAllRepos();

            if (this.currentGroupKind == PluginCategoryManager.GroupKind.DevTools)
            {
                const string SCAN_LABEL = "扫描本地插件";
                Place(InstallerWidgets.GetButtonWidth(SCAN_LABEL));
                if (InstallerWidgets.Button("##scan_dev", SCAN_LABEL))
                    this.backend.Host.ScanDevPlugins(true);
            }
            else if (this.backend.IsReady && !result.SafeMode)
            {
                this.DrawUpdateAllButton(result, Place);
            }
        }

        var title = this.sidebarView.GetTitle(this.currentGroupKind, this.currentCategoryKind) ?? string.Empty;
        var count = result == null ?
                        null :
                        SidebarView.GetCount(result, this.currentGroupKind, this.currentCategoryKind);
        ImGui.SetCursorScreenPos(start);
        InstallerWidgets.PageTitle(title, count?.ToString(), MathF.Max(1f, x - start.X));
        ImGuiHelpers.ScaledDummy(2f);

        return;

        void Place(float itemWidth)
        {
            x -= itemWidth;
            ImGui.SetCursorScreenPos
            (
                start with
                {
                    X = x
                }
            );
            x -= gap;
        }
    }

    private void DrawUpdateAllButton(PluginListResult result, Action<float> place)
    {
        if (this.backend.Operations.IsCheckingUpdatesAll)
        {
            const string CHECKING_LABEL = "正在检查更新";
            place(InstallerWidgets.GetButtonWidth(CHECKING_LABEL));
            InstallerWidgets.Button("##checking_updates", CHECKING_LABEL, enabled: false);
            return;
        }

        if (result.ReadyUpdatableCount <= 0)
            return;

        var label = $"全部更新（{result.ReadyUpdatableCount}）";
        place(InstallerWidgets.GetButtonWidth(label));
        if (InstallerWidgets.Button("##update_all", label, ButtonKind.Primary))
            this.pluginActions.Report(this.backend.Operations.SubmitUpdateAll(this.configuration.UpdateDisabledPluginsOnManualUpdate));
    }

    private void DrawListToolbar()
    {
        const string FILTER_POPUP_ID = "##filter_popup";
        var          scale           = InstallerTheme.Scale;
        var          gap             = 6f * scale;
        var          width           = ImGui.GetContentRegionAvail().X;
        var          sortWidth       = GetSortSelectorWidth();
        var          searchWidth     = MathF.Max(80f * scale, width - sortWidth - (InstallerWidgets.IconButtonSize * 2f) - (gap * 3f));

        if (InstallerWidgets.SearchBox("##plugin_search", "搜索插件", ref this.searchText, searchWidth))
        {
            this.narrowShowingDetail = false;
            this.listView.ResetScroll();
        }

        ImGui.SameLine(0f, gap);
        this.DrawPluginSortSelector(sortWidth);

        ImGui.SameLine(0f, gap);
        var filterActive = this.HasActivePluginFilters();
        if (InstallerWidgets.IconButton
            (
                "##filter",
                FontAwesomeIcon.Filter,
                filterActive ?
                    "筛选（已启用）" :
                    "筛选",
                selected: filterActive,
                filled: true
            ))
            ImGui.OpenPopup(FILTER_POPUP_ID);

        var popupPos = new Vector2(ImGui.GetItemRectMax().X,                  ImGui.GetItemRectMax().Y + (4f * scale));
        ImGui.SetNextWindowPos(popupPos, ImGuiCond.Appearing, new Vector2(1f, 0f));

        using (InstallerWidgets.PushMenuStyle())
        using (var popup = ImRaii.Popup(FILTER_POPUP_ID, ImGuiWindowFlags.AlwaysAutoResize))
        {
            if (popup)
                this.DrawPluginFilterPopup();
        }

        ImGui.SameLine(0f, gap);
        var grouped = this.configuration.UseSoilPluginManager;

        if (InstallerWidgets.IconButton
            (
                "##group_by_repo",
                FontAwesomeIcon.LayerGroup,
                grouped ?
                    "按仓库分组：开" :
                    "按仓库分组：关",
                selected: grouped,
                filled: true
            ))
        {
            this.configuration.UseSoilPluginManager = !grouped;
            this.configuration.QueueSave();
            this.listView.ResetScroll();
        }
    }

    private static float GetSortSelectorWidth()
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
        using var colors  = InstallerWidgets.PushInputColors();
        using var combo   = ImRaii.Combo("##plugin_sort", current);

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
        var isDevPage          = this.IsInstalledDevPluginsCategory();
        var installedLocked    = this.currentGroupKind == PluginCategoryManager.GroupKind.Installed || isDevPage;
        var includeInstalled   = installedLocked                                                    || this.showInstalledPlugins;
        var includeUnsupported = isDevPage                                                          || this.showUnsupportedPlugins;
        var changed            = false;

        using (InstallerWidgets.PushInputColors())
        {
            using (ImRaii.Disabled(installedLocked))
            {
                if (ImGui.Checkbox("包含已安装插件", ref includeInstalled))
                {
                    this.showInstalledPlugins = includeInstalled;
                    changed                   = true;
                }
            }

            using (ImRaii.Disabled(isDevPage))
            {
                if (ImGui.Checkbox("包含不兼容插件", ref includeUnsupported))
                {
                    this.showUnsupportedPlugins = includeUnsupported;
                    changed                     = true;
                }
            }
        }

        if (this.HasActivePluginFilters() && InstallerWidgets.Button("##reset_filters", "重置筛选", ButtonKind.Ghost))
        {
            this.showInstalledPlugins   = true;
            this.showUnsupportedPlugins = false;
            changed                     = true;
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
            var clicked = InstallerWidgets.Notice
            (
                "##loading",
                isStuck ?
                    NoticeTone.Warning :
                    NoticeTone.Info,
                isStuck ?
                    "加载耗时过长，可能有插件阻塞了加载。" :
                    "正在加载插件与仓库……",
                new NoticeAction
                (
                    isStuck ?
                        "以安全模式重启游戏" :
                        null
                )
            );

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
            InstallerWidgets.Notice("##safe_mode", NoticeTone.Warning, "安全模式：所有插件均未加载。请在“已安装”中删除问题插件，然后重启游戏。");
            ImGuiHelpers.ScaledDummy(4f);
        }

        if (!string.IsNullOrEmpty(result.StaleDalamudNewVersion))
        {
            InstallerWidgets.Notice
            (
                "##stale_dalamud",
                NoticeTone.Warning,
                $"Dalamud {result.StaleDalamudNewVersion} 发布了（当前 {Versioning.GetScmVersion()}），重启游戏后生效。"
            );
            ImGuiHelpers.ScaledDummy(4f);
        }

        this.DrawFailedReposNotice();
    }

    private void DrawFailedReposNotice()
    {
        if (this.failedRepos.Count == 0)
            return;

        var isRetrying = this.failedRepos.Exists(repo => this.retryingRepoURLs.Contains(repo.RepoURL));
        var first      = this.failedRepos[0];
        var text = this.failedRepos.Count == 1 ?
                       $"{first.DisplayName} 刷新失败" :
                       $"{this.failedRepos.Count}个仓库刷新失败";
        text += this.failedRepos.TrueForAll(repo => repo.LastSuccessUTC.HasValue) ?
                    "，当前显示上次的数据。" :
                    "。";

        var clicked = InstallerWidgets.Notice
        (
            "##failed_repos",
            NoticeTone.Error,
            text,
            new NoticeAction
            (
                isRetrying ?
                    "正在重试" :
                    "重试",
                !isRetrying
            ),
            new NoticeAction("查看")
        );

        switch (clicked)
        {
            case 0:
                foreach (var repo in this.failedRepos)
                    this.retryingRepoURLs.Add(repo.RepoURL);
                this.backend.Repos.RetryAllFailedRepos();
                break;
            case 1:
                this.OpenToRepositories();
                break;
        }

        ImGuiHelpers.ScaledDummy(4f);
    }

    private void UpdateFailedRepos(IReadOnlyList<RepoStatus> repos)
    {
        if (ReferenceEquals(this.lastReposRef, repos))
            return;

        this.lastReposRef = repos;
        this.failedRepos.Clear();

        foreach (var repo in repos)
        {
            if (repo.State == PluginRepositoryState.Fail)
                this.failedRepos.Add(repo);
        }
    }

    private readonly record struct PageKey
    (
        PluginCategoryManager.GroupKind    Group,
        PluginCategoryManager.CategoryKind Category,
        bool                               IsDetail
    );

    #region 常量

    private const float COMPACT_DEFAULT_WIDTH      = 640f;
    private const float DEFAULT_DETAIL_WIDTH       = 400f;
    private const float WIDE_UTILITY_DEFAULT_WIDTH = 860f;
    private const float MIN_COMPACT_WIDTH          = 460f;
    private const float MIN_EXPANDED_WIDTH         = 780f;
    private const float MIN_MANAGEMENT_WIDTH       = 740f;
    private const float MIN_LIST_WIDTH             = 340f;
    private const float MIN_PINNED_LIST_WIDTH      = 420f;
    private const float MIN_DETAIL_WIDTH           = 340f;
    private const float MIN_UTILITY_CONTENT_WIDTH  = 640f;
    private const float DEFAULT_WINDOW_HEIGHT      = 640f;
    private const float MIN_WINDOW_HEIGHT          = 560f;
    private const float MIN_COMPACT_LAYOUT_HEIGHT  = 500f;

    private static readonly (string Label, PluginSortKind Kind)[] SortOptions =
    [
        ("名称", PluginSortKind.Alphabetical),
        ("下载次数", PluginSortKind.DownloadCount),
        ("最近更新", PluginSortKind.LastUpdate),
        ("新插件优先", PluginSortKind.NewOrNot),
        ("启用状态", PluginSortKind.EnabledDisabled),
        ("在合集中", PluginSortKind.ProfileOrNot)
    ];

    #endregion
}
