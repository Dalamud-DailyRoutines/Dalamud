using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Internal.Windows.Settings.Pages;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Interface.Windowing;

namespace Dalamud.Interface.Internal.Windows.Settings;

/// <summary>
/// Dalamud 主设置窗口，采用与插件安装器一致的视觉风格与即时生效模式。
/// </summary>
internal sealed class SettingsWindow : Window
{
    private readonly DalamudConfiguration      configuration;
    private readonly GameInterfaceSettingsPage gameInterfacePage;
    private readonly SettingsPageBase[]        pages;
    private readonly SettingsSidebarView       sidebarView;
    private readonly UITransition              pageFade = new(0.16f, 1f);

    private SettingsPageKind activeKind  = SettingsPageKind.General;
    private SettingsPageKind shownKind   = SettingsPageKind.General;
    private string           searchInput = string.Empty;
    private bool             isSearchInputPrefilled;
    private bool             wasShowingSearch;

    /// <summary>
    /// Initializes a new instance of the <see cref="SettingsWindow"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="imageCache">插件图标缓存。</param>
    public SettingsWindow(DalamudConfiguration configuration, PluginImageCache imageCache)
        : base("Dalamud 设置###XlSettings2", ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse)
    {
        this.configuration = configuration;

        this.Size = new Vector2(820f, 620f);
        this.SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2(460f,  420f),
            MaximumSize = new Vector2(1780f, 1080f)
        };
        this.SizeCondition = ImGuiCond.FirstUseEver;

        this.gameInterfacePage = new GameInterfaceSettingsPage(configuration);

        this.pages =
        [
            new GeneralSettingsPage(configuration),
            new AppearanceSettingsPage(configuration),
            new WindowInteractionSettingsPage(configuration),
            this.gameInterfacePage,
            new AudioSettingsPage(configuration, imageCache),
            new AdvancedSettingsPage(configuration)
        ];

        this.sidebarView = new SettingsSidebarView(configuration, this.pages, this.Navigate);
    }

    private SettingsPageBase ActivePage => this.GetPage(this.activeKind);

    /// <summary>
    /// 打开设置窗口并切换到指定分类。
    /// </summary>
    /// <param name="kind">目标设置分类。</param>
    public void OpenTo(SettingsOpenKind kind)
    {
        var target = kind switch
        {
            SettingsOpenKind.General       => SettingsPageKind.General,
            SettingsOpenKind.LookAndFeel   => SettingsPageKind.Appearance,
            SettingsOpenKind.Audio         => SettingsPageKind.Audio,
            SettingsOpenKind.ServerInfoBar => SettingsPageKind.GameInterface,
            SettingsOpenKind.Tooltips      => SettingsPageKind.GameInterface,
            SettingsOpenKind.Experimental  => SettingsPageKind.Advanced,
            _                              => SettingsPageKind.General
        };

        switch (kind)
        {
            case SettingsOpenKind.ServerInfoBar:
                this.gameInterfacePage.OpenTab(GameInterfaceSettingsPage.SubTab.DTR);
                break;

            case SettingsOpenKind.Tooltips:
                this.gameInterfacePage.OpenTab(GameInterfaceSettingsPage.SubTab.Tooltips);
                break;
        }

        var wasOpen = this.IsOpen;
        this.IsOpen = true;

        if (wasOpen)
            this.Navigate(target);
        else
            this.activeKind = this.shownKind = target;
    }

    /// <summary>
    /// 设置当前搜索文本并标记为预填状态。
    /// </summary>
    /// <param name="text">搜索关键词。</param>
    public void SetSearchText(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            this.isSearchInputPrefilled = false;
            this.searchInput            = string.Empty;
        }
        else
        {
            this.isSearchInputPrefilled = true;
            this.searchInput            = text;
        }
    }

    /// <inheritdoc/>
    public override void OnOpen()
    {
        UIText.ClearCache();

        if (!this.isSearchInputPrefilled)
            this.searchInput = string.Empty;

        this.shownKind = this.activeKind;
        this.ActivePage.OnOpen();
        base.OnOpen();
    }

    /// <inheritdoc/>
    public override void OnClose()
    {
        this.ActivePage.OnClose();
        this.configuration.QueueSave();

        if (this.isSearchInputPrefilled)
        {
            this.isSearchInputPrefilled = false;
            this.searchInput            = string.Empty;
        }

        base.OnClose();
    }

    /// <inheritdoc/>
    public override void Draw()
    {
        UITheme.Refresh(this.configuration.SettingsCompact);

        using var popupBackground = ImRaii.PushColor(ImGuiCol.PopupBg, UITheme.Popup);

        var scale      = UITheme.Scale;
        var style      = ImGui.GetStyle();
        var drawList   = ImGui.GetWindowDrawList();
        var windowPos  = ImGui.GetWindowPos();
        var windowSize = ImGui.GetWindowSize();
        var border     = style.WindowBorderSize;

        var min = new Vector2(windowPos.X + border, ImGui.GetCursorScreenPos().Y - style.WindowPadding.Y);
        var max = windowPos + windowSize - new Vector2(border);

        var logicalWidth         = (max.X - min.X) / scale;
        var expandedSidebarWidth = this.sidebarView.MeasureExpandedWidth();
        var sidebarHasRoom       = logicalWidth - (expandedSidebarWidth / scale) >= MIN_CONTENT_WIDTH;
        var settledSidebarWidth  = this.sidebarView.GetSettledWidth(sidebarHasRoom);
        var visibleSidebarWidth  = this.sidebarView.UpdateVisibleWidth(sidebarHasRoom);

        var contentLeft  = min.X + visibleSidebarWidth;
        var contentWidth = max.X - min.X - settledSidebarWidth;

        drawList.PushClipRect(min, max, false);
        drawList.AddRectFilled
        (
            min,
            max with
            {
                X = contentLeft
            },
            UITheme.U32(UITheme.Sunken),
            style.WindowRounding,
            ImDrawFlags.RoundCornersBottomLeft
        );
        drawList.PopClipRect();

        const ImGuiWindowFlags PANE_FLAGS = ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoBackground;
        var                    inset      = 6f * scale;
        using var              background = ImRaii.PushColor(ImGuiCol.ChildBg, Vector4.Zero);

        var sidebarLayoutWidth = this.sidebarView.IsCollapsed ?
                                     visibleSidebarWidth :
                                     expandedSidebarWidth;
        ImGui.SetCursorScreenPos(min + new Vector2(inset, inset + scale));
        ImGui.PushClipRect
        (
            min,
            max with
            {
                X = contentLeft
            },
            true
        );

        using (var sidebar = ImRaii.Child
               (
                   "##XlSettingsNav"u8,
                   new Vector2(MathF.Max(1f, sidebarLayoutWidth - (inset * 2f)), MathF.Max(1f, max.Y - min.Y - (inset * 2f))),
                   false,
                   PANE_FLAGS
               ))
        {
            if (sidebar)
            {
                this.sidebarView.Draw
                (
                    new SettingsSidebarView.SidebarContext
                    (
                        this.activeKind,
                        sidebarHasRoom,
                        min,
                        max - min
                    )
                );
            }
        }

        ImGui.PopClipRect();

        var isSearching = !string.IsNullOrWhiteSpace(this.searchInput);
        if (this.shownKind != this.activeKind || this.wasShowingSearch != isSearching)
            this.pageFade.Start(0f, 1f);
        this.shownKind        = this.activeKind;
        this.wasShowingSearch = isSearching;

        var gutter   = 12f * scale;
        var pageMin  = new Vector2(contentLeft + gutter,                        min.Y + gutter);
        var pageSize = new Vector2(MathF.Max(1f, contentWidth - (gutter * 2f)), MathF.Max(1f, max.Y - (4f * scale) - pageMin.Y));

        ImGui.SetCursorScreenPos(pageMin);
        ImGui.PushClipRect
        (
            min with
            {
                X = contentLeft
            },
            max,
            true
        );

        using (UIWidgets.PushAlpha(this.pageFade.Advance()))
        using (var page = ImRaii.Child("##XlSettingsContent"u8, pageSize, false, PANE_FLAGS))
        {
            if (page)
                this.DrawContent(isSearching);
        }

        ImGui.PopClipRect();

        foreach (var p in this.pages)
            p.DrawModals();
    }

    private SettingsPageBase GetPage(SettingsPageKind kind) =>
        this.pages.FirstOrDefault(p => p.Kind == kind) ?? this.pages[0];

    private void Navigate(SettingsPageKind target)
    {
        if (this.activeKind == target)
        {
            this.searchInput = string.Empty;
            return;
        }

        this.ActivePage.OnClose();
        this.activeKind  = target;
        this.searchInput = string.Empty;
        this.ActivePage.OnOpen();
    }

    private void DrawContent(bool isSearching)
    {
        var activePage = this.ActivePage;
        var start      = ImGui.GetCursorScreenPos();
        var availW     = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var titleRight = start.X + availW;

        if (!isSearching)
            titleRight = activePage.DrawHeaderActions(start, titleRight);

        ImGui.SetCursorScreenPos(start);
        UIWidgets.PageTitle
        (
            isSearching ?
                "搜索结果" :
                activePage.Title,
            null,
            MathF.Max(1f, titleRight - start.X)
        );
        ImGuiHelpers.ScaledDummy(6f);

        UIWidgets.SearchBox("##settings_search", "搜索设置项…", ref this.searchInput, availW);
        ImGuiHelpers.ScaledDummy(8f);

        using var scroll = ImRaii.Child("##XlSettingsScroll"u8, new Vector2(-1f, -1f), false);
        if (!scroll)
            return;

        if (isSearching)
            this.DrawSearchResults();
        else
            activePage.Draw();
    }

    private void DrawSearchResults()
    {
        var any = false;

        foreach (var page in this.pages)
        {
            var matches = page.SearchEntries.Where(e => e.Matches(this.searchInput)).ToList();
            if (matches.Count == 0)
                continue;

            if (any)
            {
                ImGuiHelpers.ScaledDummy(10f);
                UIWidgets.Divider();
                ImGuiHelpers.ScaledDummy(10f);
            }

            any = true;
            var onNavigate = matches.Select(e => e.OnNavigate).FirstOrDefault(callback => callback != null);
            this.DrawSearchGroupHeader(page, onNavigate);

            var renderedGroups = new HashSet<string>(StringComparer.Ordinal);

            for (var i = 0; i < matches.Count; i++)
            {
                var entry = matches[i];
                if (entry.GroupKey != null && !renderedGroups.Add(entry.GroupKey))
                    continue;

                using var id = ImRaii.PushId($"sr_{page.Kind}_{i}");
                entry.DrawAction();
                ImGuiHelpers.ScaledDummy(2f);
            }
        }

        if (any)
            return;

        if (UIWidgets.EmptyState(FontAwesomeIcon.Search, "未找到匹配的设置项", "请尝试更换关键词。", "清空搜索"))
            this.searchInput = string.Empty;
    }

    private void DrawSearchGroupHeader(SettingsPageBase page, Action? onNavigate)
    {
        const string JUMP_LABEL = "前往页面";

        var start  = ImGui.GetCursorScreenPos();
        var availW = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var btnW   = UIWidgets.GetButtonWidth(JUMP_LABEL);

        ImGui.SetCursorScreenPos
        (
            start with
            {
                Y = start.Y + ((UITheme.ControlHeight - ImGui.GetTextLineHeight()) * 0.5f)
            }
        );
        ImGui.TextColored(UITheme.AccentText, page.Title);

        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = start.X + availW - btnW
            }
        );

        if (UIWidgets.Button($"##jump_{page.Kind}", JUMP_LABEL, ButtonKind.Ghost))
        {
            this.Navigate(page.Kind);
            onNavigate?.Invoke();
        }

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(availW, UITheme.ControlHeight));
        ImGuiHelpers.ScaledDummy(2f);
    }

    #region 常量

    private const float MIN_CONTENT_WIDTH = 340f;

    #endregion
}
