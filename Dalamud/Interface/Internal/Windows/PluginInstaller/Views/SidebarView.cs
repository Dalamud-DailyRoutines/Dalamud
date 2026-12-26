using System.Collections.Generic;
using System.Numerics;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal.Types;

using CategoryKind = Dalamud.Interface.Internal.PluginCategoryManager.CategoryKind;
using GroupKind = Dalamud.Interface.Internal.PluginCategoryManager.GroupKind;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 可折叠侧栏。默认收起为图标条以节省宽度；展开状态会被记住，
/// 但当窗口放不下展开的侧栏时，改为以浮层展示完整导航，不挤占内容。
/// <para>
/// 侧栏从不滚动：高度不足时先把分类收进一个入口，再按常用程度从低到高收纳其余条目。
/// 展开与收起只响应点击；关闭浮层的点击不会落到下方的插件行上。
/// </para>
/// </summary>
internal sealed class SidebarView
{
    /// <summary>
    /// 收起时的宽度（未缩放）。
    /// </summary>
    public const float CollapsedWidth = 44f;

    private const float MinExpandedWidth = 164f;
    private const string FlyoutPopupId = "##sidebar_flyout";
    private const string MorePopupId = "##sidebar_more";
    private const string ShieldPopupId = "##sidebar_shield";
    private const string SettingsLabel = "Dalamud 设置";
    private const int FirstTagCategory = 100;
    private const float ItemGap = 2f;
    private const float FooterGap = 6f;
    private const float Inset = 6f;

    // 浮层关闭后仍短暂拦截点击，防止双击的第二下点开下方的插件
    private const double ShieldSeconds = 0.3;

    private static readonly (GroupKind Group, CategoryKind Category)[] MyPluginItems =
    [
        (GroupKind.Installed, CategoryKind.All),
        (GroupKind.Installed, CategoryKind.UpdateablePlugins),
        (GroupKind.Installed, CategoryKind.EnabledPlugins),
        (GroupKind.Installed, CategoryKind.DisabledPlugins),
        (GroupKind.Installed, CategoryKind.FavoritePlugins),
        (GroupKind.Installed, CategoryKind.IsTesting),
        (GroupKind.Installed, CategoryKind.IncompatiblePlugins),
    ];

    private static readonly (GroupKind Group, CategoryKind Category)[] ManagementItems =
    [
        (GroupKind.Management, CategoryKind.PluginProfiles),
        (GroupKind.Management, CategoryKind.Repositories),
        (GroupKind.Management, CategoryKind.PluginChangelogs),
    ];

    private static readonly (GroupKind Group, CategoryKind Category)[] DevToolItems =
    [
        (GroupKind.DevTools, CategoryKind.DevInstalled),
        (GroupKind.DevTools, CategoryKind.IconTester),
    ];

    // 高度不足时依次收入“更多”的条目；带提醒的页面（可更新、不兼容、仓库）始终留在外面
    private static readonly CategoryKind[] CollapseOrder =
    [
        CategoryKind.IconTester,
        CategoryKind.DevInstalled,
        CategoryKind.DisabledPlugins,
        CategoryKind.EnabledPlugins,
        CategoryKind.IsTesting,
        CategoryKind.PluginChangelogs,
        CategoryKind.FavoritePlugins,
        CategoryKind.PluginProfiles,
    ];

    private readonly PluginInstallerBackend backend;
    private readonly DalamudConfiguration configuration;
    private readonly Action<GroupKind, CategoryKind> onSelect;
    private readonly List<(GroupKind Group, CategoryKind Category)> tagItems = [];
    private readonly List<(GroupKind Group, CategoryKind Category)> collapsedItems = [];

    private double shieldUntil;
    private float expandedWidth;

    /// <summary>
    /// Initializes a new instance of the <see cref="SidebarView"/> class.
    /// </summary>
    /// <param name="backend">安装器后端协调器。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="onSelect">选择页面时的回调。</param>
    public SidebarView(
        PluginInstallerBackend backend,
        DalamudConfiguration configuration,
        Action<GroupKind, CategoryKind> onSelect)
    {
        this.backend = backend;
        this.configuration = configuration;
        this.onSelect = onSelect;
    }

    /// <summary>
    /// 获取页面显示名称。
    /// </summary>
    /// <param name="group">分组。</param>
    /// <param name="category">分类。</param>
    /// <returns>显示名称；分类不存在时为空。</returns>
    public string? GetTitle(GroupKind group, CategoryKind category) => (group, category) switch
    {
        (GroupKind.Available, CategoryKind.All) => "全部插件",
        (GroupKind.Installed, CategoryKind.All) => "已安装",
        (GroupKind.Management, CategoryKind.PluginChangelogs) => "更新日志",
        _ => this.FindCategory(category)?.Name,
    };

    /// <summary>
    /// 获取页面对应的插件数量。
    /// </summary>
    /// <param name="result">列表查询快照。</param>
    /// <param name="group">分组。</param>
    /// <param name="category">分类。</param>
    /// <returns>数量；该页面没有计数时为空。</returns>
    public static int? GetCount(PluginListResult result, GroupKind group, CategoryKind category) => (group, category) switch
    {
        (GroupKind.Available, _) => result.AvailableCategoryCounts?.TryGetValue(category, out var count) == true ? count : null,
        (GroupKind.Installed, CategoryKind.All) => result.InstalledCount,
        (GroupKind.Installed, CategoryKind.UpdateablePlugins) => result.UpdatableCount,
        (GroupKind.Installed, CategoryKind.EnabledPlugins) => result.EnabledCount,
        (GroupKind.Installed, CategoryKind.DisabledPlugins) => result.DisabledCount,
        (GroupKind.Installed, CategoryKind.IncompatiblePlugins) => result.IncompatibleCount,
        (GroupKind.Installed, CategoryKind.FavoritePlugins) => result.FavoriteCount,
        (GroupKind.Installed, CategoryKind.IsTesting) => result.TestingCount,
        (GroupKind.Management, CategoryKind.PluginProfiles) => result.PresetCount,
        (GroupKind.DevTools, CategoryKind.DevInstalled) => result.DevCount,
        _ => null,
    };

    /// <summary>
    /// 按当前字体与各条目的名称计算展开宽度，使名称不被截断；须在每帧绘制侧栏前调用。
    /// </summary>
    /// <param name="result">列表查询快照。</param>
    /// <returns>展开宽度（像素）。</returns>
    public float MeasureExpandedWidth(PluginListResult result)
    {
        this.CollectTagItems(result);

        var width = MathF.Max(InstallerWidgets.GetNavItemWidth(SettingsLabel, null), InstallerWidgets.GetNavItemWidth(GetDensityLabel(false), null));
        width = MathF.Max(width, this.MeasureLabels(result, [(GroupKind.Available, CategoryKind.All)]));
        width = MathF.Max(width, this.MeasureLabels(result, MyPluginItems));
        width = MathF.Max(width, this.MeasureLabels(result, ManagementItems));
        width = MathF.Max(width, this.MeasureLabels(result, this.tagItems));
        if (this.configuration.DevMode == true)
            width = MathF.Max(width, this.MeasureLabels(result, DevToolItems));

        this.expandedWidth = MathF.Max(MinExpandedWidth * InstallerTheme.Scale, width + (Inset * 2f * InstallerTheme.Scale));
        return this.expandedWidth;
    }

    /// <summary>
    /// 侧栏本帧是否展开。
    /// </summary>
    /// <param name="hasRoom">窗口是否放得下展开的侧栏。</param>
    /// <returns>是否展开。</returns>
    public bool IsExpanded(bool hasRoom) => hasRoom && this.configuration.PluginInstallerSidebarExpanded;

    /// <summary>
    /// 在当前子窗口内绘制侧栏。
    /// </summary>
    /// <param name="context">侧栏上下文。</param>
    public void Draw(in SidebarContext context)
    {
        var expanded = this.IsExpanded(context.HasRoom);
        using var spacing = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, new Vector2(0f, ItemGap * InstallerTheme.Scale));

        this.DrawExpandButton(in context, expanded);
        this.DrawFlyout(in context);
        this.DrawShield(in context);
        if (this.DrawItems(in context, !expanded))
            this.RaiseShield();

        this.DrawFooter(!expanded);
    }

    private static FontAwesomeIcon GetIcon(GroupKind group, CategoryKind category) => (group, category) switch
    {
        (GroupKind.Available, CategoryKind.All) => FontAwesomeIcon.ThLarge,
        (GroupKind.Installed, CategoryKind.All) => FontAwesomeIcon.BoxOpen,
        (_, CategoryKind.UpdateablePlugins) => FontAwesomeIcon.ArrowCircleUp,
        (_, CategoryKind.EnabledPlugins) => FontAwesomeIcon.CheckCircle,
        (_, CategoryKind.DisabledPlugins) => FontAwesomeIcon.Ban,
        (_, CategoryKind.FavoritePlugins) => FontAwesomeIcon.Star,
        (_, CategoryKind.IsTesting) => FontAwesomeIcon.Flask,
        (_, CategoryKind.AvailableForTesting) => FontAwesomeIcon.Vial,
        (_, CategoryKind.IncompatiblePlugins) => FontAwesomeIcon.ExclamationTriangle,
        (_, CategoryKind.PluginProfiles) => FontAwesomeIcon.LayerGroup,
        (_, CategoryKind.Repositories) => FontAwesomeIcon.Database,
        (_, CategoryKind.PluginChangelogs) => FontAwesomeIcon.History,
        (_, CategoryKind.DevInstalled) => FontAwesomeIcon.Wrench,
        (_, CategoryKind.IconTester) => FontAwesomeIcon.Image,
        (_, CategoryKind.Hidden) => FontAwesomeIcon.EyeSlash,
        (_, CategoryKind.Jobs) => FontAwesomeIcon.Briefcase,
        (_, CategoryKind.Ui) => FontAwesomeIcon.WindowMaximize,
        (_, CategoryKind.MiniGames) => FontAwesomeIcon.Gamepad,
        (_, CategoryKind.Inventory) => FontAwesomeIcon.Archive,
        (_, CategoryKind.Sound) => FontAwesomeIcon.Music,
        (_, CategoryKind.Social) => FontAwesomeIcon.Users,
        (_, CategoryKind.Utility) => FontAwesomeIcon.Tools,
        _ => FontAwesomeIcon.Shapes,
    };

    private static void DrawSection(string title, bool compact)
    {
        var scale = InstallerTheme.Scale;
        var start = ImGui.GetCursorScreenPos();
        if (compact)
        {
            var width = ImGui.GetContentRegionAvail().X;
            var y = MathF.Round(start.Y + (4f * scale));
            ImGui.GetWindowDrawList().AddRectFilled(
                new Vector2(start.X + (6f * scale), y),
                new Vector2(start.X + width - (6f * scale), y + 1f),
                InstallerTheme.U32(InstallerTheme.Divider));
            ImGui.Dummy(new Vector2(1f, 9f * scale));
            return;
        }

        var height = ImGui.GetTextLineHeight() + (12f * scale);
        ImGui.GetWindowDrawList().AddText(start + new Vector2(10f * scale, 9f * scale), InstallerTheme.U32(InstallerTheme.TextMuted), title);
        ImGui.Dummy(new Vector2(1f, height));
    }

    private static ImRaii.PopupDisposable BeginOverlay(string id, in SidebarContext context)
    {
        ImGui.SetNextWindowPos(context.BodyMin);
        ImGui.SetNextWindowSize(context.BodySize);
        using var background = ImRaii.PushColor(ImGuiCol.PopupBg, Vector4.Zero);
        using var padding = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, Vector2.Zero);
        using var border = ImRaii.PushStyle(ImGuiStyleVar.PopupBorderSize, 0f);
        return ImRaii.Popup(id, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoMove);
    }

    private static string FormatFailedCount(int count) => $"{count} 失败";

    private static string GetDensityLabel(bool isCompactLayout) => isCompactLayout ? "切换为宽松" : "切换为紧凑";

    private static float GetSectionHeight(bool compact) =>
        (compact ? 9f * InstallerTheme.Scale : ImGui.GetTextLineHeight() + (12f * InstallerTheme.Scale)) + (ItemGap * InstallerTheme.Scale);

    private void DrawExpandButton(in SidebarContext context, bool expanded)
    {
        var label = expanded ? "收起侧栏" : "展开侧栏";
        if (!InstallerWidgets.NavItem("##expand", FontAwesomeIcon.Bars, label, null, false, compact: !expanded))
            return;

        if (context.HasRoom)
        {
            this.configuration.PluginInstallerSidebarExpanded = !expanded;
            this.configuration.QueueSave();
        }
        else
        {
            ImGui.OpenPopup(FlyoutPopupId);
        }
    }

    /// <summary>
    /// 绘制浮层导航。浮层铺满窗口主体，点击导航以外的区域只会关闭浮层，滚轮也不会带动下方的列表。
    /// </summary>
    private void DrawFlyout(in SidebarContext context)
    {
        using var flyout = BeginOverlay(FlyoutPopupId, in context);
        if (!flyout)
            return;

        var scale = InstallerTheme.Scale;
        var inset = Inset * scale;
        var min = context.BodyMin;
        var max = context.BodyMin + context.BodySize;
        var panelRight = min.X + this.expandedWidth;
        var drawList = ImGui.GetWindowDrawList();
        drawList.AddRectFilled(min, max, InstallerTheme.U32(new Vector4(0f, 0f, 0f, 0.4f)), ImGui.GetStyle().WindowRounding, ImDrawFlags.RoundCornersBottom);
        drawList.AddRectFilled(min, max with { X = panelRight }, InstallerTheme.U32(InstallerTheme.Popup), ImGui.GetStyle().WindowRounding, ImDrawFlags.RoundCornersBottomLeft);

        ImGui.SetCursorScreenPos(min with { X = panelRight });
        var dismissed = ImGui.InvisibleButton(
            "##dismiss",
            Vector2.Max(Vector2.One, max - (min with { X = panelRight })),
            ImGuiButtonFlags.MouseButtonLeft | ImGuiButtonFlags.MouseButtonRight);

        // 与图标条同位置起排，展开按钮原地变为收起按钮
        ImGui.SetCursorScreenPos(min + new Vector2(inset, inset + scale));
        using (var panel = ImRaii.Child(
                   "##panel"u8,
                   new Vector2(this.expandedWidth - (inset * 2f), context.BodySize.Y - (inset * 2f)),
                   false,
                   ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse))
        {
            if (panel)
            {
                dismissed |= InstallerWidgets.NavItem("##collapse", FontAwesomeIcon.Bars, "收起侧栏", null, false);
                dismissed |= this.DrawItems(in context, false);
                dismissed |= this.DrawFooter(false);
            }
        }

        if (!dismissed)
            return;

        ImGui.CloseCurrentPopup();
        this.RaiseShield();
    }

    private void RaiseShield() => this.shieldUntil = ImGui.GetTime() + ShieldSeconds;

    private void DrawShield(in SidebarContext context)
    {
        var isActive = ImGui.GetTime() < this.shieldUntil;
        if (isActive && !ImGui.IsPopupOpen(ShieldPopupId))
            ImGui.OpenPopup(ShieldPopupId);

        using var shield = BeginOverlay(ShieldPopupId, in context);
        if (!shield)
            return;

        if (!isActive)
            ImGui.CloseCurrentPopup();
    }

    /// <summary>
    /// 绘制固定在底部的布局密度切换与设置入口。
    /// </summary>
    /// <param name="compact">是否为图标条。</param>
    /// <returns>是否离开了安装器，浮层应随之关闭。</returns>
    private bool DrawFooter(bool compact)
    {
        ImGui.SetCursorPosY(ImGui.GetWindowHeight() - (InstallerTheme.ControlHeight * 2f) - (ItemGap * InstallerTheme.Scale));

        var isCompactLayout = this.configuration.PluginInstallerCompact;
        if (InstallerWidgets.NavItem(
            "##density",
            isCompactLayout ? FontAwesomeIcon.ExpandAlt : FontAwesomeIcon.CompressAlt,
            GetDensityLabel(isCompactLayout),
            null,
            false,
            compact: compact))
        {
            this.configuration.PluginInstallerCompact = !isCompactLayout;
            this.configuration.QueueSave();
        }

        if (!InstallerWidgets.NavItem("##settings", FontAwesomeIcon.Cog, SettingsLabel, null, false, compact: compact))
            return false;

        Service<DalamudInterface>.Get().OpenSettings();
        return true;
    }

    private bool DrawItems(in SidebarContext context, bool compact)
    {
        var inlineTags = this.CollapseToFit(in context, compact);
        var selected = this.DrawItem(in context, GroupKind.Available, CategoryKind.All, compact);

        selected |= this.DrawGroup(in context, "我的插件", MyPluginItems, compact);
        selected |= this.DrawGroup(in context, "管理", ManagementItems, compact);
        if (inlineTags)
            selected |= this.DrawGroup(in context, "分类", this.tagItems, compact);
        else if (this.tagItems.Count > 0 || this.collapsedItems.Count > 0)
            selected |= this.DrawMoreMenu(in context, compact);

        if (this.configuration.DevMode == true)
            selected |= this.DrawGroup(in context, "开发工具", DevToolItems, compact);

        return selected;
    }

    private bool DrawGroup(in SidebarContext context, string title, IReadOnlyList<(GroupKind Group, CategoryKind Category)> items, bool compact)
    {
        var selected = false;
        var hasTitle = false;
        foreach (var item in items)
        {
            if (!this.IsVisible(in context, item.Group, item.Category) || this.collapsedItems.Contains(item))
                continue;

            if (!hasTitle)
                DrawSection(title, compact);
            hasTitle = true;
            selected |= this.DrawItem(in context, item.Group, item.Category, compact);
        }

        return selected;
    }

    /// <summary>
    /// 计算哪些条目需要收进“更多”，使侧栏无需滚动。
    /// </summary>
    /// <param name="context">侧栏上下文。</param>
    /// <param name="compact">是否为图标条。</param>
    /// <returns>分类能否逐项列出；图标条始终将其合并。</returns>
    private bool CollapseToFit(in SidebarContext context, bool compact)
    {
        this.collapsedItems.Clear();
        var itemHeight = InstallerTheme.ControlHeight + (ItemGap * InstallerTheme.Scale);
        var sectionHeight = GetSectionHeight(compact);

        // 顶部的展开按钮、“全部插件”与底部的布局切换、设置始终保留
        var available = context.ItemsHeight - (itemHeight * 4f) - (FooterGap * InstallerTheme.Scale);
        var required = this.MeasureGroup(in context, MyPluginItems, itemHeight, sectionHeight) +
                       this.MeasureGroup(in context, ManagementItems, itemHeight, sectionHeight);
        if (this.configuration.DevMode == true)
            required += this.MeasureGroup(in context, DevToolItems, itemHeight, sectionHeight);

        if (!compact && required + this.MeasureGroup(in context, this.tagItems, itemHeight, sectionHeight) <= available)
            return true;

        required += itemHeight + GetSectionHeight(true);
        foreach (var category in CollapseOrder)
        {
            if (required <= available)
                break;

            var group = category switch
            {
                CategoryKind.IconTester or CategoryKind.DevInstalled => GroupKind.DevTools,
                CategoryKind.PluginChangelogs or CategoryKind.PluginProfiles => GroupKind.Management,
                _ => GroupKind.Installed,
            };
            if (!this.IsVisible(in context, group, category))
                continue;

            this.collapsedItems.Add((group, category));
            required -= itemHeight;
            if (category == CategoryKind.DevInstalled)
                required -= sectionHeight;
        }

        return false;
    }

    private float MeasureLabels(PluginListResult result, IReadOnlyList<(GroupKind Group, CategoryKind Category)> items)
    {
        var width = 0f;
        foreach (var (group, category) in items)
        {
            var title = this.GetTitle(group, category);
            if (string.IsNullOrEmpty(title))
                continue;

            // 仓库始终按出现失败计数时预留，避免刷新过程中侧栏宽度变化
            var trailing = category == CategoryKind.Repositories ? FormatFailedCount(9) : GetCount(result, group, category)?.ToString();
            width = MathF.Max(width, InstallerWidgets.GetNavItemWidth(title, trailing));
        }

        return width;
    }

    private float MeasureGroup(in SidebarContext context, IReadOnlyList<(GroupKind Group, CategoryKind Category)> items, float itemHeight, float sectionHeight)
    {
        var count = 0;
        foreach (var (group, category) in items)
        {
            if (this.IsVisible(in context, group, category))
                count++;
        }

        return count == 0 ? 0f : sectionHeight + (count * itemHeight);
    }

    /// <summary>
    /// 分类与放不下的条目合并为一个入口，点击后在旁边展开。
    /// </summary>
    private bool DrawMoreMenu(in SidebarContext context, bool compact)
    {
        DrawSection(string.Empty, true);

        var current = (context.Group, context.Category);
        var isSelected = this.tagItems.Contains(current) || this.collapsedItems.Contains(current);
        var isHighlighted = context.HighlightedCategories.Count > 0;
        var name = this.collapsedItems.Count > 0 ? "更多" : "分类";
        if (InstallerWidgets.NavItem(
            "##more",
            isSelected ? GetIcon(context.Group, context.Category) : this.collapsedItems.Count > 0 ? FontAwesomeIcon.EllipsisH : FontAwesomeIcon.Tags,
            !isSelected ? name : compact ? $"{name}：{this.GetTitle(context.Group, context.Category)}" : this.GetTitle(context.Group, context.Category) ?? name,
            isHighlighted && compact ? "有匹配的分类" : null,
            isSelected,
            isHighlighted ? InstallerTheme.AccentText : null,
            isHighlighted,
            compact))
        {
            ImGui.OpenPopup(MorePopupId);
        }

        var scale = InstallerTheme.Scale;
        var min = ImGui.GetItemRectMin();
        var max = ImGui.GetItemRectMax();
        if (!compact)
        {
            InstallerWidgets.DrawIcon(
                ImGui.GetWindowDrawList(),
                FontAwesomeIcon.ChevronRight,
                new Vector2(max.X - (13f * InstallerTheme.GlyphScale), (min.Y + max.Y) * 0.5f),
                InstallerTheme.TextMuted,
                0.7f);
        }

        ImGui.SetNextWindowPos(new Vector2(max.X + (8f * scale), min.Y), ImGuiCond.Always, new Vector2(0f, 0.3f));
        ImGui.SetNextWindowSize(new Vector2(this.expandedWidth, 0f));
        using var padding = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, ImGuiHelpers.ScaledVector2(6f, 6f));
        using var popup = ImRaii.Popup(MorePopupId);
        if (!popup)
            return false;

        var selected = false;
        for (var i = this.collapsedItems.Count - 1; i >= 0; i--)
            selected |= this.DrawItem(in context, this.collapsedItems[i].Group, this.collapsedItems[i].Category, false);

        if (this.tagItems.Count > 0 && this.collapsedItems.Count > 0)
            DrawSection("分类", false);
        foreach (var (group, category) in this.tagItems)
            selected |= this.DrawItem(in context, group, category, false);

        if (selected)
            ImGui.CloseCurrentPopup();
        return selected;
    }

    private void CollectTagItems(PluginListResult result)
    {
        this.tagItems.Clear();
        if (this.configuration.DoPluginTest)
            this.tagItems.Add((GroupKind.Available, CategoryKind.AvailableForTesting));

        foreach (var group in this.backend.GetGroups())
        {
            if (group.GroupKind != GroupKind.Available)
                continue;

            foreach (var category in group.Categories)
            {
                if ((int)category >= FirstTagCategory)
                    this.tagItems.Add((GroupKind.Available, category));
            }
        }

        if (result.HasHiddenPlugins)
            this.tagItems.Add((GroupKind.Available, CategoryKind.Hidden));
    }

    private bool IsVisible(in SidebarContext context, GroupKind group, CategoryKind category) => category switch
    {
        CategoryKind.IsTesting => this.configuration.DoPluginTest,
        CategoryKind.IncompatiblePlugins => GetCount(context.Result, group, category) > 0,
        _ => !string.IsNullOrEmpty(this.GetTitle(group, category)),
    };

    private bool DrawItem(in SidebarContext context, GroupKind group, CategoryKind category, bool compact)
    {
        var title = this.GetTitle(group, category);
        if (string.IsNullOrEmpty(title))
            return false;

        var count = GetCount(context.Result, group, category);
        var trailing = count?.ToString();
        Vector4? trailingColor = null;
        if (category == CategoryKind.UpdateablePlugins && count > 0)
        {
            trailingColor = InstallerTheme.AccentText;
        }
        else if (category == CategoryKind.IncompatiblePlugins)
        {
            trailingColor = InstallerTheme.Error;
        }
        else if (category == CategoryKind.Repositories && context.FailedRepoCount > 0)
        {
            trailing = FormatFailedCount(context.FailedRepoCount);
            trailingColor = InstallerTheme.Error;
        }

        if (!InstallerWidgets.NavItem(
            $"##nav_{(int)group}_{(int)category}",
            GetIcon(group, category),
            title,
            trailing,
            context.Group == group && context.Category == category,
            trailingColor,
            group == GroupKind.Available && context.HighlightedCategories.Contains(category),
            compact))
        {
            return false;
        }

        this.onSelect(group, category);
        return true;
    }

    private PluginCategoryManager.CategoryInfo? FindCategory(CategoryKind category)
    {
        foreach (var info in this.backend.GetCategories())
        {
            if (info.CategoryKind == category)
                return info;
        }

        return null;
    }

    /// <summary>
    /// 侧栏单帧上下文。
    /// </summary>
    /// <param name="Result">列表查询快照。</param>
    /// <param name="Group">当前分组。</param>
    /// <param name="Category">当前分类。</param>
    /// <param name="HighlightedCategories">命中搜索的分类。</param>
    /// <param name="FailedRepoCount">刷新失败的仓库数。</param>
    /// <param name="HasRoom">窗口是否放得下展开的侧栏。</param>
    /// <param name="BodyMin">窗口主体（标题栏以下）的左上角。</param>
    /// <param name="BodySize">窗口主体的尺寸。</param>
    /// <param name="ItemsHeight">侧栏可用高度；恒定扣除任务栏高度，避免任务出现时条目移位。</param>
    internal readonly record struct SidebarContext(
        PluginListResult Result,
        GroupKind Group,
        CategoryKind Category,
        IReadOnlySet<CategoryKind> HighlightedCategories,
        int FailedRepoCount,
        bool HasRoom,
        Vector2 BodyMin,
        Vector2 BodySize,
        float ItemsHeight);
}
