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
/// </summary>
internal sealed class SidebarView
{
    /// <summary>
    /// 收起时的宽度（未缩放）。
    /// </summary>
    public const float CollapsedWidth = 44f;

    /// <summary>
    /// 展开时的宽度（未缩放）。
    /// </summary>
    public const float ExpandedWidth = 164f;

    private const string FlyoutPopupId = "##sidebar_flyout";
    private const string TagsPopupId = "##sidebar_tags";
    private const int FirstTagCategory = 100;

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

    private readonly PluginInstallerBackend backend;
    private readonly DalamudConfiguration configuration;
    private readonly Action<GroupKind, CategoryKind> onSelect;
    private readonly List<(GroupKind Group, CategoryKind Category)> tagItems = [];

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
        var footerHeight = InstallerTheme.ControlHeight + (6f * InstallerTheme.Scale);
        using var spacing = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, new Vector2(0f, 2f * InstallerTheme.Scale));

        this.DrawExpandButton(in context, expanded);

        using (var items = ImRaii.Child(
                   "##sidebar_items"u8,
                   new Vector2(-1, MathF.Max(1f, ImGui.GetContentRegionAvail().Y - footerHeight)),
                   false,
                   expanded ? ImGuiWindowFlags.None : ImGuiWindowFlags.NoScrollbar))
        {
            if (items)
                this.DrawItems(in context, !expanded);
        }

        ImGui.SetCursorPosY(ImGui.GetWindowHeight() - InstallerTheme.ControlHeight);
        this.DrawSettingsItem(!expanded);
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

    private void DrawExpandButton(in SidebarContext context, bool expanded)
    {
        var label = expanded ? "收起侧栏" : "展开侧栏";
        if (InstallerWidgets.NavItem("##expand", FontAwesomeIcon.Bars, label, null, false, compact: !expanded))
        {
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

        ImGuiHelpers.ScaledDummy(2f);
        if (context.HasRoom)
            return;

        ImGui.SetNextWindowPos(ImGui.GetWindowPos());
        ImGui.SetNextWindowSizeConstraints(new Vector2((ExpandedWidth + 12f) * InstallerTheme.Scale, 0f), new Vector2((ExpandedWidth + 12f) * InstallerTheme.Scale, ImGui.GetWindowHeight()));
        using var padding = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, ImGuiHelpers.ScaledVector2(6f, 6f));
        using var flyout = ImRaii.Popup(FlyoutPopupId);
        if (!flyout)
            return;

        if (this.DrawItems(in context, false))
            ImGui.CloseCurrentPopup();
    }

    private void DrawSettingsItem(bool compact)
    {
        if (InstallerWidgets.NavItem("##settings", FontAwesomeIcon.Cog, "Dalamud 设置", null, false, compact: compact))
            Service<DalamudInterface>.Get().OpenSettings();
    }

    private bool DrawItems(in SidebarContext context, bool compact)
    {
        var selected = this.DrawItem(in context, GroupKind.Available, CategoryKind.All, compact);

        DrawSection("我的插件", compact);
        foreach (var (group, category) in MyPluginItems)
            selected |= this.DrawItem(in context, group, category, compact);

        DrawSection("管理", compact);
        foreach (var (group, category) in ManagementItems)
            selected |= this.DrawItem(in context, group, category, compact);

        this.CollectTagItems(context.Result);
        if (this.tagItems.Count > 0)
        {
            DrawSection("分类", compact);
            if (compact)
                this.DrawTagMenu(in context);
            else
                selected |= this.DrawTagItems(in context);
        }

        if (this.configuration.DevMode == true)
        {
            DrawSection("开发工具", compact);
            foreach (var (group, category) in DevToolItems)
                selected |= this.DrawItem(in context, group, category, compact);
        }

        return selected;
    }

    private bool DrawTagItems(in SidebarContext context)
    {
        var selected = false;
        foreach (var (group, category) in this.tagItems)
            selected |= this.DrawItem(in context, group, category, false);
        return selected;
    }

    /// <summary>
    /// 收起时分类合并为一个入口，点击后在旁边展开，避免图标条过长。
    /// </summary>
    private void DrawTagMenu(in SidebarContext context)
    {
        var group = context.Group;
        var category = context.Category;
        var isSelected = this.tagItems.Contains((group, category));
        var isHighlighted = context.HighlightedCategories.Count > 0;
        var label = isSelected ? $"分类：{this.GetTitle(group, category)}" : "分类";
        if (InstallerWidgets.NavItem(
            "##tags",
            isSelected ? GetIcon(group, category) : FontAwesomeIcon.Tags,
            label,
            isHighlighted ? "有匹配的分类" : null,
            isSelected,
            isHighlighted ? InstallerTheme.AccentText : null,
            compact: true))
        {
            ImGui.OpenPopup(TagsPopupId);
        }

        var min = ImGui.GetItemRectMin();
        var max = ImGui.GetItemRectMax();
        ImGui.SetNextWindowPos(new Vector2(max.X + (8f * InstallerTheme.Scale), min.Y), ImGuiCond.Always, new Vector2(0f, 0.3f));
        ImGui.SetNextWindowSize(new Vector2(ExpandedWidth * InstallerTheme.Scale, 0f));
        using var padding = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, ImGuiHelpers.ScaledVector2(6f, 6f));
        using var popup = ImRaii.Popup(TagsPopupId);
        if (!popup)
            return;

        if (this.DrawTagItems(in context))
            ImGui.CloseCurrentPopup();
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

    private bool DrawItem(in SidebarContext context, GroupKind group, CategoryKind category, bool compact)
    {
        var title = this.GetTitle(group, category);
        if (string.IsNullOrEmpty(title) || (category == CategoryKind.IsTesting && !this.configuration.DoPluginTest))
            return false;

        var count = GetCount(context.Result, group, category);
        if (category == CategoryKind.IncompatiblePlugins && count is null or 0)
            return false;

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
            trailing = $"{context.FailedRepoCount} 失败";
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
    internal readonly record struct SidebarContext(
        PluginListResult Result,
        GroupKind Group,
        CategoryKind Category,
        IReadOnlySet<CategoryKind> HighlightedCategories,
        int FailedRepoCount,
        bool HasRoom);
}
