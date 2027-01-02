using System.Collections.Generic;
using System.Linq;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Gui.Dtr;
using Dalamud.Game.Tooltip;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
/// 游戏界面设置页面，整合“基本情报”与“道具帮助”条目管理。
/// </summary>
internal sealed class GameInterfaceSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration  configuration;
    private readonly SettingsSearchEntry[] searchEntries;

    private SubTab  activeTab;
    private string? draggingKey;

    /// <summary>
    /// Initializes a new instance of the <see cref="GameInterfaceSettingsPage"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public GameInterfaceSettingsPage(DalamudConfiguration configuration)
    {
        this.configuration = configuration;

        this.searchEntries =
        [
            new SettingsSearchEntry
            (
                DTR_ENTRIES_TITLE,
                DTR_ENTRIES_DESC,
                DTR_SECTION,
                "dtr server info bar 基本情报 条目 排序 显隐",
                DrawDTREntriesSummaryRow,
                OnNavigate: () => this.OpenTab(SubTab.DTR)
            ),
            new SettingsSearchEntry
            (
                DTR_SPACING_TITLE,
                DTR_SPACING_DESC,
                DTR_SECTION,
                "dtr spacing gap 基本情报 间距",
                this.DrawDTRSpacingRow,
                OnNavigate: () => this.OpenTab(SubTab.DTR)
            ),
            new SettingsSearchEntry
            (
                DTR_DIRECTION_TITLE,
                DTR_DIRECTION_DESC,
                DTR_SECTION,
                "dtr direction align swap 基本情报 方向",
                this.DrawDTRDirectionRow,
                OnNavigate: () => this.OpenTab(SubTab.DTR)
            ),
            new SettingsSearchEntry
            (
                TOOLTIP_ENTRIES_TITLE,
                TOOLTIP_ENTRIES_DESC,
                TOOLTIP_SECTION,
                "tooltip item 道具帮助 提示 条目 排序 显隐",
                DrawTooltipEntriesSummaryRow,
                OnNavigate: () => this.OpenTab(SubTab.Tooltips)
            )
        ];
    }

    /// <summary>
    /// 游戏界面子标签页。
    /// </summary>
    public enum SubTab
    {
        /// <summary>
        /// 基本情报。
        /// </summary>
        DTR,

        /// <summary>
        /// 道具帮助。
        /// </summary>
        Tooltips
    }

    /// <inheritdoc/>
    public override SettingsPageKind Kind => SettingsPageKind.GameInterface;

    /// <inheritdoc/>
    public override string Title => "游戏界面";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.LayerGroup;

    /// <inheritdoc/>
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => this.searchEntries;

    /// <summary>
    /// 切换到指定子标签页。
    /// </summary>
    /// <param name="tab">目标子标签页。</param>
    public void OpenTab(SubTab tab)
    {
        if (this.activeTab == tab)
            return;

        this.activeTab   = tab;
        this.draggingKey = null;
    }

    /// <inheritdoc/>
    public override void OnClose()
    {
        this.draggingKey = null;
        base.OnClose();
    }

    /// <inheritdoc/>
    public override void Draw()
    {
        if (UIWidgets.UnderlineTabs("##game_interface_tabs", (int)this.activeTab, TabLabels, out var nextTab))
            this.OpenTab((SubTab)nextTab);

        ImGuiHelpers.ScaledDummy(8f);

        if (this.activeTab == SubTab.DTR)
            this.DrawDTRTab();
        else
            this.DrawTooltipsTab();
    }

    private static void DrawDTREntriesSummaryRow() =>
        UIWidgets.SettingControlRow
        (
            "##dtr_entries_summary",
            DTR_ENTRIES_TITLE,
            DTR_ENTRIES_DESC,
            0f,
            static _ => UIWidgets.InlineText("前往“基本情报”标签页管理", UITheme.TextMuted)
        );

    private static void DrawTooltipEntriesSummaryRow() =>
        UIWidgets.SettingControlRow
        (
            "##tooltip_entries_summary",
            TOOLTIP_ENTRIES_TITLE,
            TOOLTIP_ENTRIES_DESC,
            0f,
            static _ => UIWidgets.InlineText("前往“道具帮助”标签页管理", UITheme.TextMuted)
        );

    private void DrawDTRTab()
    {
        UIWidgets.Notice("##dtr_hint", NoticeTone.Info, "部分插件会向“基本情报”界面添加条目，拖动条目可调整顺序，右侧开关控制显示状态。");
        ImGuiHelpers.ScaledDummy(8f);

        var dtrBar     = Service<DtrBar>.Get();
        var rawOrder   = this.configuration.DtrOrder  ?? [];
        var rawIgnore  = this.configuration.DtrIgnore ?? [];
        var order      = rawOrder.Where(dtrBar.HasEntry).ToList();
        var ignore     = rawIgnore.Where(dtrBar.HasEntry).ToList();
        var orderLeft  = rawOrder.Where(x => !order.Contains(x)).ToList();
        var ignoreLeft = rawIgnore.Where(x => !ignore.Contains(x)).ToList();

        if (order.Count == 0)
        {
            UIWidgets.EmptyState(FontAwesomeIcon.InfoCircle, "暂无基本情报条目", "当前没有已加载的插件向基本情报栏注册条目。");
        }
        else
        {
            var ignoreSet = new HashSet<string>(ignore, StringComparer.Ordinal);
            SettingsReorderHelper.DrawList
            (
                "dtr_entries",
                order,
                ignoreSet,
                ref this.draggingKey,
                static key => key,
                () =>
                {
                    this.configuration.DtrOrder = [.. order, .. orderLeft];
                    dtrBar.ApplySort();
                    this.configuration.QueueSave();
                },
                (key, isShown) =>
                {
                    if (isShown)
                        ignore.Remove(key);
                    else if (!ignore.Contains(key))
                        ignore.Add(key);

                    this.configuration.DtrIgnore = [.. ignore, .. ignoreLeft];
                    dtrBar.MakeDirty(key);
                    this.configuration.QueueSave();
                }
            );
        }

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader("布局");
        this.DrawDTRSpacingRow();
        ImGuiHelpers.ScaledDummy(2f);
        this.DrawDTRDirectionRow();
        ImGuiHelpers.ScaledDummy(6f);
    }

    private void DrawDTRSpacingRow()
    {
        var spacing = this.configuration.DtrSpacing;

        UIWidgets.SettingControlRow
        (
            "##dtr_spacing",
            DTR_SPACING_TITLE,
            DTR_SPACING_DESC,
            180f * UITheme.Scale,
            width =>
            {
                if (UIWidgets.SliderInt("##spacing_slider", ref spacing, 0, 40, "%d px", width))
                    this.configuration.DtrSpacing = spacing;

                if (ImGui.IsItemDeactivatedAfterEdit())
                    this.configuration.QueueSave();
            }
        );
    }

    private void DrawDTRDirectionRow()
    {
        var index = this.configuration.DtrSwapDirection ?
                        1 :
                        0;
        var width = 180f * UITheme.Scale;

        UIWidgets.SettingControlRow
        (
            "##dtr_direction",
            DTR_DIRECTION_TITLE,
            DTR_DIRECTION_DESC,
            width,
            controlWidth =>
            {
                if (!UIWidgets.SegmentedControl("##direction_seg", index, DirectionLabels, out var nextIndex, controlWidth))
                    return;

                this.configuration.DtrSwapDirection = nextIndex == 1;
                this.configuration.QueueSave();
            }
        );
    }

    private void DrawTooltipsTab()
    {
        UIWidgets.Notice("##tooltips_hint", NoticeTone.Info, "部分插件会向“道具帮助”界面添加条目，拖动条目可调整顺序，右侧开关控制显示状态。");
        ImGuiHelpers.ScaledDummy(8f);

        var tooltipService = Service<Tooltip>.Get();
        var activeListeners = tooltipService.EventListeners
                                            .DistinctBy(listener => listener.SourceInternalName)
                                            .ToDictionary(listener => listener.SourceInternalName, listener => listener.SourcePluginName.ToString());

        var rawOrder   = this.configuration.TooltipOrder;
        var rawIgnore  = this.configuration.TooltipIgnore;
        var order      = rawOrder.Where(activeListeners.ContainsKey).Union(activeListeners.Keys).ToList();
        var ignore     = rawIgnore.Where(activeListeners.ContainsKey).ToList();
        var orderLeft  = rawOrder.Where(entry => !activeListeners.ContainsKey(entry)).ToList();
        var ignoreLeft = rawIgnore.Where(entry => !activeListeners.ContainsKey(entry)).ToList();

        if (order.Count == 0)
        {
            UIWidgets.EmptyState(FontAwesomeIcon.CommentDots, "暂无插件使用此功能", "当前没有已加载的插件注册道具帮助条目。");
            return;
        }

        var ignoreSet = new HashSet<string>(ignore, StringComparer.Ordinal);
        SettingsReorderHelper.DrawList
        (
            "tooltip_entries",
            order,
            ignoreSet,
            ref this.draggingKey,
            key => activeListeners[key],
            () =>
            {
                this.configuration.TooltipOrder = [.. order, .. orderLeft];
                this.configuration.QueueSave();
            },
            (key, isShown) =>
            {
                if (isShown)
                    ignore.Remove(key);
                else if (!ignore.Contains(key))
                    ignore.Add(key);

                this.configuration.TooltipIgnore = [.. ignore, .. ignoreLeft];
                this.configuration.QueueSave();
            }
        );
    }

    #region 常量

    private const string DTR_SECTION     = "基本情报";
    private const string TOOLTIP_SECTION = "道具帮助";

    private const string DTR_ENTRIES_TITLE     = "基本情报条目";
    private const string DTR_ENTRIES_DESC      = "拖动条目可调整顺序，右侧开关控制显示状态。";
    private const string DTR_SPACING_TITLE     = "条目间距";
    private const string DTR_SPACING_DESC      = "调整“基本情报”界面中各条目之间的间距。";
    private const string DTR_DIRECTION_TITLE   = "排列方向";
    private const string DTR_DIRECTION_DESC    = "选择条目是从右侧向左展开，还是向右展开。";
    private const string TOOLTIP_ENTRIES_TITLE = "道具帮助条目";
    private const string TOOLTIP_ENTRIES_DESC  = "拖动条目可调整顺序，右侧开关控制显示状态。";

    private static readonly string[] TabLabels =
    [
        "基本情报",
        "道具帮助"
    ];

    private static readonly string[] DirectionLabels =
    [
        "向左展开",
        "向右展开"
    ];

    #endregion
}
