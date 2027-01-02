using System.Collections.Generic;
using System.Linq;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Gui.Dtr;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
/// 基本情报（DTR）栏设置页面。
/// </summary>
internal sealed class DTRSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration  configuration;
    private readonly SettingsSearchEntry[] searchEntries;

    private string? draggingKey;

    /// <summary>
    /// Initializes a new instance of the <see cref="DTRSettingsPage"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public DTRSettingsPage(DalamudConfiguration configuration)
    {
        this.configuration = configuration;
        this.searchEntries =
        [
            new SettingsSearchEntry("条目间距", "调整“基本情报”界面中各条目之间的间距。",   "布局", "dtr spacing gap",          this.DrawSpacingRow),
            new SettingsSearchEntry("排列方向", "选择“基本情报”界面中的条目向左或向右展开。", "布局", "dtr direction align swap", this.DrawDirectionRow)
        ];
    }

    /// <inheritdoc/>
    public override SettingsPageKind Kind => SettingsPageKind.ServerInfoBar;

    /// <inheritdoc/>
    public override string Title => "基本情报";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.InfoCircle;

    /// <inheritdoc/>
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => this.searchEntries;

    /// <inheritdoc/>
    public override void OnClose()
    {
        this.draggingKey = null;
        base.OnClose();
    }

    /// <inheritdoc/>
    public override void Draw()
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
        this.DrawSpacingRow();
        ImGuiHelpers.ScaledDummy(2f);
        this.DrawDirectionRow();
        ImGuiHelpers.ScaledDummy(6f);
    }

    private void DrawSpacingRow()
    {
        var spacing = this.configuration.DtrSpacing;
        UIWidgets.SettingControlRow
        (
            "##dtr_spacing",
            "条目间距",
            "调整“基本情报”界面中各条目之间的间距。",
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

    private void DrawDirectionRow()
    {
        var index = this.configuration.DtrSwapDirection ?
                        1 :
                        0;
        var width = 180f * UITheme.Scale;

        UIWidgets.SettingControlRow
        (
            "##dtr_direction",
            "排列方向",
            "选择条目是从右侧向左展开，还是向右展开。",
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

    #region 常量

    private static readonly string[] DirectionLabels =
    [
        "向左展开",
        "向右展开"
    ];

    #endregion
}
