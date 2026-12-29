using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Threading;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.ImGuiFileDialog;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Views;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Interface.Windowing;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller;

/// <summary>
///     插件安装器。
/// </summary>
internal partial class PluginInstallerWindow : Window, IDisposable
{
    private readonly PluginImageCache           imageCache;
    private readonly DalamudConfiguration       configuration;
    private readonly PluginInstallerBackend     backend;
    private readonly InstallerModalsView        modalsView;
    private readonly ProfileAndFolderModalsView profileModals;
    private readonly PluginActions              pluginActions;
    private readonly SidebarView                sidebarView;
    private readonly PluginListView             listView;
    private readonly PluginDetailPane           detailPane;
    private readonly OperationBarView           operationBarView;
    private readonly RepoManagerView            repoManagerView;
    private readonly PluginSettingsView         settingsView;
    private readonly FileDialogManager          fileDialogManager = new();
    private readonly DateTime                   timeLoaded;

    private readonly Dictionary<string, PluginOperationSnapshot> operationsByPluginKey = new(StringComparer.Ordinal);
    private readonly HashSet<string>                             busyLockKeys          = new(StringComparer.Ordinal);
    private readonly HashSet<string>                             retryingRepoURLs      = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<RepoStatus>                            failedRepos           = [];
    private readonly InstallerTransition                         windowWidth;
    private readonly InstallerTransition                         detailFade = new(0.16f, 1f);
    private readonly InstallerTransition                         pageFade   = new(0.16f, 1f);
    private readonly Action                                      closeDetail;
    private readonly Action                                      searchAllPlugins;
    private readonly Action                                      openRepositories;
    private readonly Action                                      openLocalPluginSettings;

    private PluginCategoryManager.GroupKind    currentGroupKind    = PluginCategoryManager.GroupKind.Available;
    private PluginCategoryManager.CategoryKind currentCategoryKind = PluginCategoryManager.CategoryKind.All;
    private string                             searchText          = string.Empty;
    private bool                               isSearchTextPrefilled;
    private PluginSortKind                     sortKind             = PluginSortKind.Alphabetical;
    private bool                               showInstalledPlugins = true;
    private bool                               showUnsupportedPlugins;
    private bool                               showTestingPlugins = true;
    private string?                            selectedPluginKey;
    private bool                               narrowShowingDetail;
    private bool                               hasInitializedWidth;
    private bool                               isDetailExpanded;
    private float                              baseWidth;
    private float                              detailWidth;
    private float                              lastLogicalWidth;
    private float                              lastLogicalHeight = DEFAULT_WINDOW_HEIGHT;
    private float?                             pendingWidthSnap;
    private bool                               hasForcedSize;
    private bool                               isDocked;

    // 收起期间详情已取消选中，仍按关闭前的内容与宽度绘制到窗口收窄为止
    private string?  shownDetailKey;
    private float    shownDetailWidth;
    private PageKey? shownPage;

    private int                                    selectionResolveDirty;
    private int                                    operationsDirty  = 1;
    private IReadOnlyList<PluginOperationSnapshot> cachedOperations = [];
    private IReadOnlyList<RepoStatus>?             lastReposRef;
    private bool                                   disposed;

    /// <summary>
    ///     Initializes a new instance of the <see cref="PluginInstallerWindow" /> class.
    /// </summary>
    /// <param name="imageCache">An instance of <see cref="PluginImageCache" /> class.</param>
    /// <param name="configuration">An instance of <see cref="DalamudConfiguration" />.</param>
    public PluginInstallerWindow
    (
        PluginImageCache     imageCache,
        DalamudConfiguration configuration
    )
        : base("插件安装器###XlPluginInstaller", ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse)
    {
        IsOpen             = true;
        this.imageCache    = imageCache;
        this.configuration = configuration;

        baseWidth = configuration.PluginInstallerBaseWidth >= MIN_BASE_WIDTH ?
                        configuration.PluginInstallerBaseWidth :
                        DEFAULT_BASE_WIDTH;
        detailWidth = configuration.PluginInstallerDetailWidth is >= MIN_DETAIL_WIDTH and <= MAX_DETAIL_WIDTH ?
                          configuration.PluginInstallerDetailWidth :
                          DEFAULT_DETAIL_WIDTH;
        lastLogicalWidth = baseWidth;
        windowWidth      = new InstallerTransition(0.2f, baseWidth);

        Size          = new Vector2(baseWidth, DEFAULT_WINDOW_HEIGHT);
        SizeCondition = ImGuiCond.FirstUseEver;
        SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2(MIN_BASE_WIDTH, MIN_COMPACT_LAYOUT_HEIGHT)
        };

        backend                   =  new PluginInstallerBackend(configuration);
        backend.StateChanged      += OnBackendStateChanged;
        backend.OperationsChanged += OnBackendOperationsChanged;

        modalsView    = new InstallerModalsView(WindowName, backend.Operations);
        profileModals = new ProfileAndFolderModalsView(WindowName, backend.Profiles, modalsView.ShowError);
        pluginActions = new PluginActions
        (
            backend.Operations,
            backend.Catalog,
            backend.Preferences,
            backend.AutoUpdate,
            backend.Host,
            backend.Profiles,
            this.configuration,
            modalsView,
            profileModals
        );
        sidebarView = new SidebarView(backend.Catalog, this.configuration, Navigate);
        listView = new PluginListView
        (
            backend.Catalog,
            backend.Operations,
            backend.Repos,
            backend.Host,
            backend.Profiles,
            this.imageCache,
            this.configuration,
            pluginActions,
            profileModals
        );
        detailPane = new PluginDetailPane
        (
            backend.Catalog,
            backend.Operations,
            backend.Preferences,
            backend.Host,
            this.imageCache,
            this.configuration,
            pluginActions
        );
        operationBarView = new OperationBarView(backend.Operations);
        repoManagerView  = new RepoManagerView(backend.Repos);
        settingsView = new PluginSettingsView
        (
            backend.AutoUpdate,
            backend.Preferences,
            backend.Host,
            this.configuration,
            fileDialogManager
        );

        closeDetail             = CloseDetailAndRestoreScroll;
        searchAllPlugins        = SearchAllPlugins;
        openRepositories        = OpenToRepositories;
        openLocalPluginSettings = () => OpenToSettings(PluginSettingsView.SettingsTab.LocalPlugins);
        timeLoaded              = DateTime.Now;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (disposed)
            return;

        disposed                  =  true;
        backend.StateChanged      -= OnBackendStateChanged;
        backend.OperationsChanged -= OnBackendOperationsChanged;
        repoManagerView.Dispose();
        modalsView.Dispose();
        backend.Dispose();
    }

    /// <summary>
    ///     Open to the installer to the page specified by <paramref name="kind" />.
    /// </summary>
    /// <param name="kind">The page of the installer to open.</param>
    public void OpenTo(PluginInstallerOpenKind kind)
    {
        IsOpen = true;
        SetOpenPage(kind);
    }

    /// <summary>
    ///     打开安装器并切换到插件仓库管理视图。
    /// </summary>
    public void OpenToRepositories()
    {
        IsOpen = true;
        Navigate(PluginCategoryManager.GroupKind.Management, PluginCategoryManager.CategoryKind.Repositories);
    }

    /// <summary>
    ///     打开安装器并切换到插件设置视图。
    /// </summary>
    /// <param name="tab">目标子分页。</param>
    public void OpenToSettings(PluginSettingsView.SettingsTab tab = PluginSettingsView.SettingsTab.General)
    {
        IsOpen = true;
        settingsView.OpenTab(tab);
        Navigate(PluginCategoryManager.GroupKind.Management, PluginCategoryManager.CategoryKind.Settings);
    }

    /// <summary>
    ///     Toggle to the installer to the page specified by <paramref name="kind" />.
    /// </summary>
    /// <param name="kind">The page of the installer to open.</param>
    public void ToggleTo(PluginInstallerOpenKind kind)
    {
        Toggle();

        if (IsOpen)
            SetOpenPage(kind);
    }

    /// <summary>
    ///     Sets the current search text and marks it as prefilled.
    /// </summary>
    /// <param name="text">The search term.</param>
    public void SetSearchText(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            isSearchTextPrefilled = false;
            ClearSearch();
        }
        else
        {
            isSearchTextPrefilled = true;
            searchText            = text;
            narrowShowingDetail   = false;
            listView.ResetScroll();
        }
    }

    /// <summary>
    ///     Clear the icon and image caches, forcing a fresh download.
    /// </summary>
    public void ClearIconCache() => imageCache.ClearIconCache();

    /// <inheritdoc />
    public override void OnOpen()
    {
        InstallerText.ClearCache();
        backend.Repos.RefreshAllRepos(false);
        backend.Host.ScanDevPlugins(false);

        if (!isSearchTextPrefilled)
            ClearSearch();

        backend.Operations.ResetRecentUpdateResults();
        repoManagerView.Reset();
        settingsView.Reset();
        backend.Changelogs.CheckDalamudUpdateAsync();
    }

    /// <inheritdoc />
    public override void OnClose()
    {
        configuration.QueueSave();

        if (isSearchTextPrefilled)
        {
            isSearchTextPrefilled = false;
            ClearSearch();
        }
    }

    /// <inheritdoc />
    public override void PreDraw()
    {
        if (disposed)
            return;

        // 二者可能改变窗口宽度模式，须先于宽度计算
        ResolveSelectionIfDirty();
        EnsureValidCategorySelection();

        var scale              = ImGuiHelpers.GlobalScale;
        var maxViewportW       = GetMaxViewportLogicalWidth(scale);
        var wantDetailExpanded = ShouldExpandDetail(maxViewportW);
        var minWidth = MathF.Min
        (
            wantDetailExpanded ?
                MIN_EXPANDED_WIDTH :
                MIN_BASE_WIDTH,
            maxViewportW
        );

        if (hasInitializedWidth && wantDetailExpanded != isDetailExpanded)
        {
            var target = Math.Clamp
            (
                wantDetailExpanded ?
                    baseWidth + detailWidth :
                    baseWidth,
                minWidth,
                maxViewportW
            );
            var current = windowWidth.IsRunning ?
                              windowWidth.Value :
                              lastLogicalWidth;
            isDetailExpanded = wantDetailExpanded;
            pendingWidthSnap = null;

            // 停靠时宽度由停靠区域决定
            if (!isDocked)
            {
                lastLogicalWidth = target;
                windowWidth.Start(current, target);
            }
        }

        if (pendingWidthSnap is { } snapWidth)
        {
            pendingWidthSnap = null;
            var width = Math.Clamp(snapWidth, minWidth, maxViewportW);
            var height = lastLogicalHeight > 100f ?
                             lastLogicalHeight :
                             DEFAULT_WINDOW_HEIGHT;
            minWidth = MathF.Min(minWidth, width);

            Size          = new Vector2(ToPixels(width, scale) + 0.1f, ToPixels(height, scale) + 0.1f) / scale;
            SizeCondition = ImGuiCond.Always;
            hasForcedSize = true;
        }
        else if (windowWidth.IsRunning)
        {
            var width = windowWidth.Advance();
            var height = lastLogicalHeight > 100f ?
                             lastLogicalHeight :
                             DEFAULT_WINDOW_HEIGHT;
            minWidth = MathF.Min(minWidth, width);

            // ImGui 会对窗口尺寸向下取整，略微抬高以免浮点误差使窗口在反复开关后逐渐缩小
            Size          = new Vector2(ToPixels(width, scale) + 0.1f, ToPixels(height, scale) + 0.1f) / scale;
            SizeCondition = ImGuiCond.Always;
            hasForcedSize = true;
        }
        else if (hasForcedSize)
        {
            Size          = null;
            SizeCondition = ImGuiCond.None;
            hasForcedSize = false;
        }

        SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2
            (
                minWidth,
                configuration.PluginInstallerCompact ?
                    MIN_COMPACT_LAYOUT_HEIGHT :
                    MIN_WINDOW_HEIGHT
            )
        };
    }

    /// <inheritdoc />
    public override void Draw()
    {
        if (disposed)
            return;

        imageCache.ProcessPendingDisposals();

        isDocked = ImGui.IsWindowDocked();
        SyncWindowSizeMemory();

        var query = new PluginListQuery
        (
            currentGroupKind,
            currentCategoryKind,
            searchText,
            sortKind,
            showInstalledPlugins,
            showUnsupportedPlugins,
            showTestingPlugins,
            configuration.PluginListGroupMode
        );
        var result = backend.Catalog.QueryPlugins(in query);

        RefreshOperationsIfDirty();

        if (backend.Repos.ReposReady && retryingRepoURLs.Count > 0)
            retryingRepoURLs.Clear();

        UpdateFailedRepos(result.Repos);

        InstallerTheme.Refresh(configuration.PluginInstallerCompact);

        // 主题的浮层底色可能半透明，菜单与弹窗盖在列表上时须保证可读
        using var popupBackground = ImRaii.PushColor(ImGuiCol.PopupBg, InstallerTheme.Popup);
        DrawLayout(result);
        modalsView.Draw();
        profileModals.Draw();
    }

    /// <inheritdoc />
    public override void PostDraw() => fileDialogManager.Draw();

    private void OnBackendStateChanged(InstallerStateChangeKind changeKind)
    {
        if ((changeKind & InstallerStateChangeKind.Catalog) != 0)
            Interlocked.Exchange(ref selectionResolveDirty, 1);
    }

    private void OnBackendOperationsChanged() => Interlocked.Exchange(ref operationsDirty, 1);

    private void ClearSearch()
    {
        searchText          = string.Empty;
        narrowShowingDetail = false;
        listView.ResetScroll();
    }

    private void SetOpenPage(PluginInstallerOpenKind kind)
    {
        switch (kind)
        {
            case PluginInstallerOpenKind.AllPlugins:
                currentGroupKind    = PluginCategoryManager.GroupKind.Available;
                currentCategoryKind = PluginCategoryManager.CategoryKind.All;
                break;
            case PluginInstallerOpenKind.InstalledPlugins:
                currentGroupKind    = PluginCategoryManager.GroupKind.Installed;
                currentCategoryKind = PluginCategoryManager.CategoryKind.All;
                break;
            case PluginInstallerOpenKind.UpdateablePlugins:
                currentGroupKind    = PluginCategoryManager.GroupKind.Installed;
                currentCategoryKind = PluginCategoryManager.CategoryKind.UpdateablePlugins;
                break;
            case PluginInstallerOpenKind.Changelogs:
            case PluginInstallerOpenKind.DalamudChangelogs:
                currentGroupKind    = PluginCategoryManager.GroupKind.Management;
                currentCategoryKind = PluginCategoryManager.CategoryKind.PluginChangelogs;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
        }

        selectedPluginKey   = null;
        narrowShowingDetail = false;
        listView.ResetScroll();
    }

    private bool ShouldExpandDetail(float maxViewportLogicalWidth) =>
        IsPluginListPage()                       &&
        !string.IsNullOrEmpty(selectedPluginKey) &&
        maxViewportLogicalWidth >= MIN_EXPANDED_WIDTH;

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

    private void SyncWindowSizeMemory()
    {
        if (hasForcedSize || isDocked)
            return;

        var scale = ImGuiHelpers.GlobalScale;
        var currentLogicalSize = scale > 0f ?
                                     ImGui.GetWindowSize() / scale :
                                     ImGui.GetWindowSize();
        if (currentLogicalSize.X <= 100f || currentLogicalSize.Y <= 100f)
            return;

        var wantDetailExpanded = ShouldExpandDetail(GetMaxViewportLogicalWidth(scale));

        if (!hasInitializedWidth)
        {
            hasInitializedWidth = true;
            isDetailExpanded    = wantDetailExpanded;
            lastLogicalHeight   = currentLogicalSize.Y;

            // 上次若在详情展开态退出，imgui.ini 会保留展开后的总宽；恢复时直接归位到基准宽度
            if (!wantDetailExpanded                                           &&
                configuration.PluginInstallerBaseWidth      >= MIN_BASE_WIDTH &&
                MathF.Abs(currentLogicalSize.X - baseWidth) > 2f)
            {
                lastLogicalWidth = baseWidth;
                windowWidth.Snap(baseWidth);
                pendingWidthSnap = baseWidth;
                return;
            }

            lastLogicalWidth = currentLogicalSize.X;
            RecordCurrentWidth(wantDetailExpanded, currentLogicalSize.X);
            return;
        }

        if (wantDetailExpanded != isDetailExpanded)
            return;

        lastLogicalWidth  = currentLogicalSize.X;
        lastLogicalHeight = currentLogicalSize.Y;
        RecordCurrentWidth(isDetailExpanded, currentLogicalSize.X);
    }

    private void RecordCurrentWidth(bool detailExpanded, float logicalWidth)
    {
        if (!detailExpanded)
        {
            var width = MathF.Max(MIN_BASE_WIDTH, logicalWidth);
            baseWidth = width;
            if (MathF.Abs(configuration.PluginInstallerBaseWidth - width) > 1f)
                configuration.PluginInstallerBaseWidth = width;
            return;
        }

        if (logicalWidth < baseWidth)
        {
            baseWidth = MathF.Max(MIN_BASE_WIDTH, logicalWidth);
            if (MathF.Abs(configuration.PluginInstallerBaseWidth - baseWidth) > 1f)
                configuration.PluginInstallerBaseWidth = baseWidth;
        }

        var delta = Math.Clamp(logicalWidth - baseWidth, MIN_DETAIL_WIDTH, MAX_DETAIL_WIDTH);
        detailWidth = delta;
        if (MathF.Abs(configuration.PluginInstallerDetailWidth - delta) > 1f)
            configuration.PluginInstallerDetailWidth = delta;
    }

    private bool IsInstalledDevPluginsCategory() =>
        currentGroupKind    == PluginCategoryManager.GroupKind.Installed &&
        currentCategoryKind == PluginCategoryManager.CategoryKind.DevInstalled;

    private bool HasActivePluginFilters()
    {
        if (IsInstalledDevPluginsCategory())
            return false;

        var installedFilterActive = currentGroupKind != PluginCategoryManager.GroupKind.Installed && !showInstalledPlugins;
        return installedFilterActive || showUnsupportedPlugins || !showTestingPlugins;
    }

    private void ResolveSelectionIfDirty()
    {
        if (Interlocked.Exchange(ref selectionResolveDirty, 0) == 0 ||
            string.IsNullOrEmpty(selectedPluginKey))
            return;

        var resolved = backend.Catalog.ResolvePluginKeyAfterCatalogChange(selectedPluginKey);

        if (!string.Equals(resolved, selectedPluginKey, StringComparison.Ordinal))
        {
            // 插件键变化时详情仍是同一个插件，不重新淡入；插件消失时详情只留底色收起
            shownDetailKey    = resolved;
            selectedPluginKey = resolved;
            if (string.IsNullOrEmpty(resolved))
                narrowShowingDetail = false;
            backend.Catalog.InvalidateDetail();
        }
    }

    private void EnsureValidCategorySelection()
    {
        if (!backend.Catalog.IsSelectionValid(currentGroupKind, currentCategoryKind))
            currentCategoryKind = backend.Catalog.GetDefaultCategory(currentGroupKind);
    }

    private void RefreshOperationsIfDirty()
    {
        if (Interlocked.Exchange(ref operationsDirty, 0) == 0)
            return;

        var operations = backend.Operations.GetOperations();
        cachedOperations = operations;
        operationsByPluginKey.Clear();
        busyLockKeys.Clear();

        foreach (var candidate in operations)
        {
            var candidateActive = OperationBarView.IsActiveStage(candidate.Stage);
            if (candidateActive && !string.IsNullOrEmpty(candidate.LockKey))
                busyLockKeys.Add(candidate.LockKey);

            if (string.IsNullOrEmpty(candidate.PluginKey))
                continue;

            if (!operationsByPluginKey.TryGetValue(candidate.PluginKey, out var existing))
            {
                operationsByPluginKey[candidate.PluginKey] = candidate;
                continue;
            }

            var existingActive = OperationBarView.IsActiveStage(existing.Stage);

            if ((candidateActive                   && !existingActive) ||
                (candidateActive == existingActive && candidate.StartedAtUtc >= existing.StartedAtUtc))
                operationsByPluginKey[candidate.PluginKey] = candidate;
        }
    }

    private void Navigate(PluginCategoryManager.GroupKind group, PluginCategoryManager.CategoryKind category)
    {
        // 误点当前页面时保留已打开的详情与滚动位置
        if (currentGroupKind == group && currentCategoryKind == category)
            return;

        currentGroupKind    = group;
        currentCategoryKind = category;
        CloseDetail();
        listView.ResetScroll();
    }

    private void CloseDetail()
    {
        selectedPluginKey   = null;
        narrowShowingDetail = false;
    }

    private void CloseDetailAndRestoreScroll()
    {
        CloseDetail();
        listView.RequestRestoreScroll();
    }

    private void SearchAllPlugins()
    {
        currentGroupKind    = PluginCategoryManager.GroupKind.Available;
        currentCategoryKind = PluginCategoryManager.CategoryKind.All;
        narrowShowingDetail = false;
        listView.ResetScroll();
    }

    /// <summary>
    ///     绘制窗口布局：左侧栏、中部页面、右侧详情面板与底部任务栏。
    ///     侧栏、详情与任务栏的底色铺满到窗口边缘，以底色层次代替分隔线与边框。
    ///     <para>
    ///         过渡期间各区域始终按过渡结束后的宽度排版，只移动位置与裁剪范围，因此文字不会逐帧重新省略。
    ///     </para>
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
        var trayHeight = operationBarView.Update(cachedOperations);
        var bodyBottom = max.Y - trayHeight;

        var maxViewportW = GetMaxViewportLogicalWidth(scale);
        var isNarrow     = maxViewportW < MIN_EXPANDED_WIDTH;

        // 绘制页面时选中项可能被清除，本帧仍按布局时的选中项绘制详情，避免闪现空面板
        var detailKey  = selectedPluginKey;
        var showDetail = ShouldExpandDetail(maxViewportW);

        var isResizing = windowWidth.IsRunning && !isDocked;
        var layoutRight = isResizing ?
                              windowPos.X + ToPixels(windowWidth.Target, scale) - border :
                              max.X;

        // 展开侧栏须为内容保留可用宽度，否则退回图标条并以浮层展示导航
        var logicalWidth         = (layoutRight - min.X) / scale;
        var expandedSidebarWidth = sidebarView.MeasureExpandedWidth(result);
        var requiredContentWidth = showDetail ?
                                       MIN_LIST_WIDTH + MIN_DETAIL_WIDTH :
                                       MIN_PINNED_CONTENT_WIDTH;
        var sidebarHasRoom = logicalWidth - (expandedSidebarWidth / scale) >= requiredContentWidth;

        // 打开详情会加宽窗口；侧栏沿用基准宽度的判断，避免随之自动展开而挤窄列表
        if (showDetail)
            sidebarHasRoom &= baseWidth - (expandedSidebarWidth / scale) >= MIN_PINNED_CONTENT_WIDTH;
        var sidebarWidth        = sidebarView.GetSettledWidth(sidebarHasRoom);
        var visibleSidebarWidth = sidebarView.UpdateVisibleWidth(sidebarHasRoom);

        var contentLeft       = min.X       + visibleSidebarWidth;
        var contentWidth      = layoutRight - min.X - sidebarWidth;
        var activeDetailWidth = 0f;

        if (showDetail)
        {
            // 列表保持打开详情前的宽度，避免展开时行内容重新排版
            var listWidth = Math.Clamp
            (
                (baseWidth * scale) - sidebarWidth,
                MIN_LIST_WIDTH * scale,
                MathF.Max(MIN_LIST_WIDTH * scale, contentWidth - (MIN_DETAIL_WIDTH * scale))
            );
            activeDetailWidth = contentWidth - listWidth;
        }

        if (showDetail)
        {
            if (!string.Equals(shownDetailKey, detailKey, StringComparison.Ordinal))
                detailFade.Start(0f, 1f);
            shownDetailKey   = detailKey;
            shownDetailWidth = activeDetailWidth;
        }
        else if (!isResizing || !IsPluginListPage())
        {
            shownDetailKey   = null;
            shownDetailWidth = 0f;
        }

        var detailAlpha = showDetail ?
                              detailFade.Advance() :
                              1f - windowWidth.Progress;
        var detailLeft  = layoutRight - activeDetailWidth;
        var detailRight = detailLeft  + shownDetailWidth;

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

        if (shownDetailWidth > 0f && detailLeft < max.X)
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

        var sidebarLayoutWidth = sidebarView.IsCollapsed ?
                                     visibleSidebarWidth :
                                     expandedSidebarWidth;
        ImGui.SetCursorScreenPos(min + new Vector2(inset, inset + scale));
        ImGui.PushClipRect(min, new Vector2(contentLeft, bodyBottom), true);

        using (var sidebar = ImRaii.Child
                   ("##XlInstallerNav"u8, new Vector2(sidebarLayoutWidth - (inset * 2f), bodyBottom - min.Y - (inset * 2f)), false, PANE_FLAGS))
        {
            if (sidebar)
            {
                sidebarView.Draw
                (
                    new SidebarView.SidebarContext
                    (
                        result,
                        currentGroupKind,
                        currentCategoryKind,
                        failedRepos.Count,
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
        var currentPage = new PageKey(currentGroupKind, currentCategoryKind, isNarrow && narrowShowingDetail);
        if (shownPage is { } previousPage && previousPage != currentPage)
            pageFade.Start(0f, 1f);
        shownPage = currentPage;

        var gutter   = 10f * scale;
        var pageMin  = new Vector2(contentLeft  + gutter, min.Y     + gutter);
        var pageSize = new Vector2(contentWidth - activeDetailWidth - (gutter * 2f), bodyBottom - (4f * scale) - pageMin.Y);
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

        using (InstallerWidgets.PushAlpha(pageFade.Advance()))
        using (var page = ImRaii.Child("##XlInstallerContent"u8, Vector2.Max(Vector2.One, pageSize), false, PANE_FLAGS))
        {
            if (page)
                DrawPage(result, isNarrow);
        }

        ImGui.PopClipRect();

        if (!string.IsNullOrEmpty(shownDetailKey) && shownDetailWidth > 0f)
        {
            var padding   = 14f * scale;
            var detailMin = new Vector2(detailLeft + padding, min.Y + gutter);
            ImGui.SetCursorScreenPos(detailMin);
            using var alpha = InstallerWidgets.PushAlpha(detailAlpha);
            using var detail = ImRaii.Child
                ("##XlInstallerDetail"u8, new Vector2(detailRight - padding + (6f * scale), bodyBottom - (4f * scale)) - detailMin, false, PANE_FLAGS);
            if (detail)
                detailPane.Draw(shownDetailKey, false, closeDetail, operationsByPluginKey, busyLockKeys);
        }

        if (trayHeight > 0f)
        {
            ImGui.PushClipRect(min, max, false);
            operationBarView.Draw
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
        currentGroupKind != PluginCategoryManager.GroupKind.Management;

    private void DrawPage(PluginListResult result, bool isNarrow)
    {
        switch (currentCategoryKind)
        {
            case PluginCategoryManager.CategoryKind.Repositories:
                repoManagerView.Draw();
                return;

            case PluginCategoryManager.CategoryKind.Settings:
                settingsView.Draw();
                return;

            case PluginCategoryManager.CategoryKind.PluginChangelogs:
                DrawPageTitle(null);
                InstallerWidgets.SearchBox("##changelog_search", "搜索更新日志", ref searchText, ImGui.GetContentRegionAvail().X);
                ImGuiHelpers.ScaledDummy(4f);

                using (var scroll = ImRaii.Child("##XlInstallerChangelogScroll"u8, new Vector2(-1, -1), false))
                {
                    if (scroll)
                        DrawChangelogList(false, true);
                }

                return;
        }

        if (isNarrow && narrowShowingDetail && !string.IsNullOrEmpty(selectedPluginKey))
        {
            detailPane.Draw(selectedPluginKey, true, closeDetail, operationsByPluginKey, busyLockKeys);
            return;
        }

        DrawPluginListPage(result);
    }

    private void DrawPluginListPage(PluginListResult result)
    {
        DrawPageTitle(result);
        DrawListToolbar();
        ImGuiHelpers.ScaledDummy(2f);
        DrawNotices(result);

        using var listChild = ImRaii.Child("##XlInstallerListScroll"u8, new Vector2(-1, -1), false);
        if (!listChild)
            return;

        var context = new PluginListContext
        (
            result,
            currentGroupKind,
            currentCategoryKind,
            searchText,
            HasActivePluginFilters(),
            configuration.PluginListGroupMode,
            selectedPluginKey,
            operationsByPluginKey,
            busyLockKeys,
            searchAllPlugins,
            openRepositories,
            openLocalPluginSettings
        );
        if (listView.Draw(in context) is not { } clickedKey)
            return;

        // 再次点击已选中的插件会收起详情
        if (string.Equals(clickedKey, selectedPluginKey, StringComparison.Ordinal))
            CloseDetail();
        else
        {
            selectedPluginKey   = clickedKey;
            narrowShowingDetail = true;
        }
    }

    /// <summary>
    ///     绘制页面标题；传入列表结果时在右侧提供更新与刷新操作。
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
            var isRefreshing = !backend.Repos.ReposReady;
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
                backend.Repos.RefreshAllRepos();

            switch (currentGroupKind, currentCategoryKind)
            {
                case (PluginCategoryManager.GroupKind.Installed, PluginCategoryManager.CategoryKind.DevInstalled):
                {
                    const string SCAN_LABEL = "扫描本地插件";
                    Place(InstallerWidgets.GetButtonWidth(SCAN_LABEL));

                    if (InstallerWidgets.Button("##scan_dev", SCAN_LABEL))
                        backend.Host.ScanDevPlugins(true);

                    break;
                }
                case (PluginCategoryManager.GroupKind.Available, PluginCategoryManager.CategoryKind.Hidden) when result.HasHiddenPlugins:
                {
                    const string RESTORE_LABEL = "全部恢复";
                    Place(InstallerWidgets.GetButtonWidth(RESTORE_LABEL));

                    if (InstallerWidgets.Button("##clear_hidden", RESTORE_LABEL))
                        backend.Preferences.ClearHiddenPlugins();

                    break;
                }
                default:
                {
                    if (backend.IsReady && !result.SafeMode)
                        DrawUpdateAllButton(result, Place);

                    break;
                }
            }

            if (currentGroupKind == PluginCategoryManager.GroupKind.Installed && backend.IsReady)
                DrawProfileSwitcherButton(Place);
        }

        var title = sidebarView.GetTitle(currentGroupKind, currentCategoryKind) ?? string.Empty;
        var count = result == null ?
                        null :
                        SidebarView.GetCount(result, currentGroupKind, currentCategoryKind);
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
        if (backend.Operations.IsCheckingUpdatesAll)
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
            pluginActions.Report(backend.Operations.SubmitUpdateAll(configuration.UpdateDisabledPluginsOnManualUpdate));
    }

    private void DrawListToolbar()
    {
        const string FILTER_POPUP_ID = "##filter_popup";
        var          scale           = InstallerTheme.Scale;
        var          gap             = 6f * scale;
        var          width           = ImGui.GetContentRegionAvail().X;
        var          sortWidth       = GetSortSelectorWidth();
        var          searchWidth     = MathF.Max(80f * scale, width - sortWidth - (InstallerWidgets.IconButtonSize * 2f) - (gap * 3f));

        if (InstallerWidgets.SearchBox("##plugin_search", "搜索插件", ref searchText, searchWidth))
        {
            narrowShowingDetail = false;
            listView.ResetScroll();
        }

        ImGui.SameLine(0f, gap);
        DrawPluginSortSelector(sortWidth);

        ImGui.SameLine(0f, gap);
        var filterActive = HasActivePluginFilters();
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
                DrawPluginFilterPopup();
        }

        ImGui.SameLine(0f, gap);
        const string GROUP_POPUP_ID = "##group_mode_popup";
        var          groupMode      = configuration.PluginListGroupMode;
        var          groupActive    = groupMode != PluginGroupMode.None;
        var groupTooltip = groupMode switch
        {
            PluginGroupMode.ByRepo   => "分组：按仓库",
            PluginGroupMode.ByFolder => "分组：按文件夹",
            _                        => "分组：无"
        };
        var groupIcon = groupMode == PluginGroupMode.ByFolder ?
                            FontAwesomeIcon.FolderOpen :
                            FontAwesomeIcon.LayerGroup;

        if (InstallerWidgets.IconButton("##group_mode", groupIcon, groupTooltip, selected: groupActive, filled: true))
            ImGui.OpenPopup(GROUP_POPUP_ID);

        var groupPopupPos = new Vector2(ImGui.GetItemRectMax().X,                  ImGui.GetItemRectMax().Y + (4f * scale));
        ImGui.SetNextWindowPos(groupPopupPos, ImGuiCond.Appearing, new Vector2(1f, 0f));

        using (InstallerWidgets.PushMenuStyle())
        using (var popup = ImRaii.Popup(GROUP_POPUP_ID, ImGuiWindowFlags.AlwaysAutoResize))
        {
            if (popup)
                DrawGroupModePopup();
        }
    }

    private void DrawGroupModePopup()
    {
        var current = configuration.PluginListGroupMode;

        if (ImGui.MenuItem("不分组", current == PluginGroupMode.None) && current != PluginGroupMode.None)
        {
            configuration.PluginListGroupMode = PluginGroupMode.None;
            configuration.QueueSave();
            listView.ResetScroll();
        }

        if (ImGui.MenuItem("按仓库分组", current == PluginGroupMode.ByRepo) && current != PluginGroupMode.ByRepo)
        {
            configuration.PluginListGroupMode = PluginGroupMode.ByRepo;
            configuration.QueueSave();
            listView.ResetScroll();
        }

        if (ImGui.MenuItem("按文件夹分组", current == PluginGroupMode.ByFolder) && current != PluginGroupMode.ByFolder)
        {
            configuration.PluginListGroupMode = PluginGroupMode.ByFolder;
            configuration.QueueSave();
            listView.ResetScroll();
        }

        ImGui.Separator();

        if (ImGui.MenuItem("新建文件夹……"))
        {
            profileModals.ShowTextPrompt
            (
                "新建文件夹",
                string.Empty,
                "创建",
                name =>
                {
                    var created = backend.Profiles.CreateFolder(name);

                    if (created.Success)
                    {
                        configuration.PluginListGroupMode = PluginGroupMode.ByFolder;
                        configuration.QueueSave();
                    }
                    else if (!string.IsNullOrEmpty(created.ErrorMessage))
                        modalsView.ShowError(created.ErrorMessage);
                }
            );
        }

        if (ImGui.MenuItem("导入分享码……"))
            profileModals.ShowImportShareCode();
    }

    private void DrawProfileSwitcherButton(Action<float> place)
    {
        const string PROFILE_POPUP_ID = "##profile_switcher_popup";
        var          overview         = backend.Profiles.GetProfileOverview();
        var          hasCustom        = overview.Profiles.Count    > 1;
        var          isNonDefault     = overview.ActiveProfileGUID != Plugin.Internal.Profiles.ProfileManager.DefaultProfileGUID;

        if (!hasCustom)
        {
            place(InstallerWidgets.IconButtonSize);
            if (InstallerWidgets.IconButton("##profile_switcher", FontAwesomeIcon.Suitcase, "插件方案", filled: true))
                ImGui.OpenPopup(PROFILE_POPUP_ID);
        }
        else
        {
            var label = overview.ActiveProfileName;
            var width = InstallerWidgets.GetButtonWidth(label, FontAwesomeIcon.Suitcase);
            place(width);
            if (InstallerWidgets.Button
                (
                    "##profile_switcher",
                    label,
                    isNonDefault ?
                        ButtonKind.Primary :
                        ButtonKind.Secondary,
                    FontAwesomeIcon.Suitcase,
                    !overview.IsBusy,
                    "切换插件方案",
                    width
                ))
                ImGui.OpenPopup(PROFILE_POPUP_ID);
        }

        var scale    = InstallerTheme.Scale;
        var popupPos = new Vector2(ImGui.GetItemRectMax().X,                  ImGui.GetItemRectMax().Y + (4f * scale));
        ImGui.SetNextWindowPos(popupPos, ImGuiCond.Appearing, new Vector2(1f, 0f));

        using (InstallerWidgets.PushMenuStyle())
        using (var popup = ImRaii.Popup(PROFILE_POPUP_ID, ImGuiWindowFlags.AlwaysAutoResize))
        {
            if (!popup)
                return;

            foreach (var profile in overview.Profiles)
            {
                using var id = ImRaii.PushId(profile.GUID.ToString("N"));
                var label = profile.IsBoundToCurrentCharacter ?
                                $"{profile.Name}  [当前角色]" :
                                profile.Name;
                if (ImGui.MenuItem(label, profile.IsActive, !overview.IsBusy))
                    pluginActions.Report(backend.Profiles.SwitchProfile(profile.GUID));
            }

            ImGui.Separator();

            if (ImGui.MenuItem("新建空白方案……"))
            {
                profileModals.ShowTextPrompt
                (
                    "新建方案",
                    string.Empty,
                    "创建",
                    name =>
                    {
                        var res = backend.Profiles.CreateProfile(name, null, true);
                        if (!res.Success && !string.IsNullOrEmpty(res.ErrorMessage))
                            modalsView.ShowError(res.ErrorMessage);
                    }
                );
            }

            if (ImGui.MenuItem("复制当前方案……"))
            {
                var sourceGUID = overview.ActiveProfileGUID;
                profileModals.ShowTextPrompt
                (
                    "复制方案",
                    $"{overview.ActiveProfileName} 副本",
                    "创建",
                    name =>
                    {
                        var res = backend.Profiles.CreateProfile(name, sourceGUID, true);
                        if (!res.Success && !string.IsNullOrEmpty(res.ErrorMessage))
                            modalsView.ShowError(res.ErrorMessage);
                    }
                );
            }

            if (ImGui.MenuItem("将当前启用存为文件夹……"))
            {
                profileModals.ShowTextPrompt
                (
                    "保存为文件夹",
                    overview.ActiveProfileName,
                    "创建",
                    name =>
                    {
                        var res = backend.Profiles.CreateFolderFromActiveProfile(name);

                        if (res.Success)
                        {
                            configuration.PluginListGroupMode = PluginGroupMode.ByFolder;
                            configuration.QueueSave();
                        }
                        else if (!string.IsNullOrEmpty(res.ErrorMessage))
                            modalsView.ShowError(res.ErrorMessage);
                    }
                );
            }

            if (overview.CurrentCharacterContentID != 0)
            {
                ImGui.Separator();
                var currentBound = overview.Bindings.FirstOrDefault(b => b.ContentID == overview.CurrentCharacterContentID);
                var isBoundHere  = currentBound?.ProfileGUID == overview.ActiveProfileGUID;

                if (ImGui.MenuItem("绑定当前角色到此方案", isBoundHere))
                {
                    if (isBoundHere)
                        pluginActions.Report(backend.Profiles.UnbindCharacter(overview.CurrentCharacterContentID));
                    else
                    {
                        pluginActions.Report
                        (
                            backend.Profiles.BindCharacter
                            (
                                overview.CurrentCharacterContentID,
                                overview.CurrentCharacterName       ?? string.Empty,
                                overview.CurrentCharacterServerName ?? string.Empty,
                                overview.ActiveProfileGUID
                            )
                        );
                    }
                }
            }

            ImGui.Separator();

            if (ImGui.MenuItem("管理方案……"))
                profileModals.ShowManageProfiles();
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
        var current = Array.Find(SortOptions, option => option.Kind == sortKind).Label;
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
            if (ImGui.Selectable(option.Label, sortKind == option.Kind) && sortKind != option.Kind)
            {
                sortKind = option.Kind;
                listView.ResetScroll();
            }
        }
    }

    private void DrawPluginFilterPopup()
    {
        var isDevPage          = IsInstalledDevPluginsCategory();
        var installedLocked    = currentGroupKind == PluginCategoryManager.GroupKind.Installed || isDevPage;
        var includeInstalled   = installedLocked                                               || showInstalledPlugins;
        var includeUnsupported = isDevPage                                                     || showUnsupportedPlugins;
        var includeTesting     = isDevPage                                                     || showTestingPlugins;
        var changed            = false;

        using (InstallerWidgets.PushInputColors())
        {
            using (ImRaii.Disabled(installedLocked))
            {
                if (ImGui.Checkbox("包含已安装插件", ref includeInstalled))
                {
                    showInstalledPlugins = includeInstalled;
                    changed              = true;
                }
            }

            using (ImRaii.Disabled(isDevPage))
            {
                if (ImGui.Checkbox("包含不兼容插件", ref includeUnsupported))
                {
                    showUnsupportedPlugins = includeUnsupported;
                    changed                = true;
                }

                if (ImGui.Checkbox("包含测试版插件", ref includeTesting))
                {
                    showTestingPlugins = includeTesting;
                    changed            = true;
                }
            }
        }

        if (HasActivePluginFilters() && InstallerWidgets.Button("##reset_filters", "重置筛选", ButtonKind.Ghost))
        {
            showInstalledPlugins   = true;
            showUnsupportedPlugins = false;
            showTestingPlugins     = true;
            changed                = true;
        }

        if (changed)
            listView.ResetScroll();
    }

    /// <summary>
    ///     绘制列表上方的提示条；均不阻塞已就绪的内容。
    /// </summary>
    private void DrawNotices(PluginListResult result)
    {
        // 尚无内容时由空状态说明加载进度，仅在加载过久时额外提示
        var isStuck = DateTime.Now - timeLoaded > TimeSpan.FromSeconds(30);

        if (!backend.IsReady && (isStuck || result.Rows.Count > 0))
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
                configuration.PluginSafeMode = true;
                configuration.ForceSave();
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

        DrawFailedReposNotice();
    }

    private void DrawFailedReposNotice()
    {
        if (failedRepos.Count == 0)
            return;

        var isRetrying = failedRepos.Exists(repo => retryingRepoURLs.Contains(repo.RepoURL));
        var first      = failedRepos[0];
        var text = failedRepos.Count == 1 ?
                       $"{first.DisplayName} 刷新失败" :
                       $"{failedRepos.Count}个仓库刷新失败";
        text += failedRepos.TrueForAll(repo => repo.LastSuccessUTC.HasValue) ?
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
                foreach (var repo in failedRepos)
                    retryingRepoURLs.Add(repo.RepoURL);
                backend.Repos.RetryAllFailedRepos();
                break;
            case 1:
                OpenToRepositories();
                break;
        }

        ImGuiHelpers.ScaledDummy(4f);
    }

    private void UpdateFailedRepos(IReadOnlyList<RepoStatus> repos)
    {
        if (ReferenceEquals(lastReposRef, repos))
            return;

        lastReposRef = repos;
        failedRepos.Clear();

        foreach (var repo in repos)
        {
            if (repo.State == PluginRepositoryState.Fail)
                failedRepos.Add(repo);
        }
    }

    private readonly record struct PageKey
    (
        PluginCategoryManager.GroupKind    Group,
        PluginCategoryManager.CategoryKind Category,
        bool                               IsDetail
    );

    #region 常量

    private const float DEFAULT_BASE_WIDTH        = 640f;
    private const float DEFAULT_DETAIL_WIDTH      = 400f;
    private const float MIN_BASE_WIDTH            = 460f;
    private const float MIN_EXPANDED_WIDTH        = 780f;
    private const float MIN_LIST_WIDTH            = 340f;
    private const float MIN_PINNED_CONTENT_WIDTH  = 420f;
    private const float MIN_DETAIL_WIDTH          = 340f;
    private const float MAX_DETAIL_WIDTH          = 800f;
    private const float DEFAULT_WINDOW_HEIGHT     = 640f;
    private const float MIN_WINDOW_HEIGHT         = 560f;
    private const float MIN_COMPACT_LAYOUT_HEIGHT = 500f;

    private static readonly (string Label, PluginSortKind Kind)[] SortOptions =
    [
        ("名称", PluginSortKind.Alphabetical),
        ("下载次数", PluginSortKind.DownloadCount),
        ("最近更新", PluginSortKind.LastUpdate),
        ("新插件优先", PluginSortKind.NewOrNot),
        ("启用状态", PluginSortKind.EnabledDisabled)
    ];

    #endregion
}
