using System.Collections.Generic;
using System.Linq;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Tooltip;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
/// 道具帮助（Tooltip）设置页面。
/// </summary>
internal sealed class TooltipsSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration configuration;

    private string? draggingKey;

    /// <summary>
    /// Initializes a new instance of the <see cref="TooltipsSettingsPage"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public TooltipsSettingsPage(DalamudConfiguration configuration) => this.configuration = configuration;

    /// <inheritdoc/>
    public override SettingsPageKind Kind => SettingsPageKind.Tooltips;

    /// <inheritdoc/>
    public override string Title => "道具帮助";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.CommentDots;

    /// <inheritdoc/>
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => [];

    /// <inheritdoc/>
    public override void OnClose()
    {
        this.draggingKey = null;
        base.OnClose();
    }

    /// <inheritdoc/>
    public override void Draw()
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
}
