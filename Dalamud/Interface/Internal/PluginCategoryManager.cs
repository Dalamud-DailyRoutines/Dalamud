using System.Collections.Generic;
using System.Linq;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal;

/// <summary>
/// 插件安装器侧栏分组与页面定义。
/// </summary>
internal sealed class PluginCategoryManager
{
    /// <summary>
    /// 侧栏主分组类型。
    /// </summary>
    public enum GroupKind
    {
        /// <summary>
        /// 我的插件。
        /// </summary>
        Installed,

        /// <summary>
        /// 插件库。
        /// </summary>
        Available,

        /// <summary>
        /// 管理页面。
        /// </summary>
        Management
    }

    /// <summary>
    /// 侧栏页面类型。
    /// </summary>
    public enum CategoryKind
    {
        /// <summary>
        /// 全部插件。
        /// </summary>
        All = 0,

        /// <summary>
        /// 已隐藏的插件。
        /// </summary>
        Hidden = 3,

        /// <summary>
        /// 本地开发插件。
        /// </summary>
        DevInstalled = 10,

        /// <summary>
        /// 更新日志。
        /// </summary>
        PluginChangelogs = 13,

        /// <summary>
        /// 可更新插件。
        /// </summary>
        UpdateablePlugins = 15,

        /// <summary>
        /// 已启用插件。
        /// </summary>
        EnabledPlugins = 16,

        /// <summary>
        /// 已禁用插件。
        /// </summary>
        DisabledPlugins = 17,

        /// <summary>
        /// 不兼容插件。
        /// </summary>
        IncompatiblePlugins = 18,

        /// <summary>
        /// 收藏插件。
        /// </summary>
        FavoritePlugins = 19,

        /// <summary>
        /// 插件仓库管理。
        /// </summary>
        Repositories = 20,

        /// <summary>
        /// 插件设置。
        /// </summary>
        Settings = 21,

        /// <summary>
        /// 插件方案管理。
        /// </summary>
        Profiles = 22
    }

    /// <summary>
    /// Gets 所有已知页面定义。
    /// </summary>
    public CategoryInfo[] CategoryList { get; } =
    [
        new(CategoryKind.All, "所有"),
        new(CategoryKind.Hidden, "已隐藏"),
        new(CategoryKind.DevInstalled, "本地"),
        new(CategoryKind.PluginChangelogs, "更新日志"),
        new(CategoryKind.UpdateablePlugins, "可更新"),
        new(CategoryKind.EnabledPlugins, "已启用"),
        new(CategoryKind.DisabledPlugins, "已禁用"),
        new(CategoryKind.IncompatiblePlugins, "不兼容"),
        new(CategoryKind.FavoritePlugins, "收藏"),
        new(CategoryKind.Profiles, "插件方案"),
        new(CategoryKind.Repositories, "插件仓库"),
        new(CategoryKind.Settings, "插件设置")
    ];

    /// <summary>
    /// Gets 所有已知侧栏分组定义。
    /// </summary>
    public GroupInfo[] GroupList { get; } =
    [
        new
        (
            GroupKind.Installed,
            "我的插件",
            CategoryKind.All,
            CategoryKind.UpdateablePlugins,
            CategoryKind.EnabledPlugins,
            CategoryKind.DisabledPlugins,
            CategoryKind.FavoritePlugins,
            CategoryKind.DevInstalled,
            CategoryKind.IncompatiblePlugins
        ),
        new
        (
            GroupKind.Available,
            "插件库",
            CategoryKind.All,
            CategoryKind.Hidden
        ),
        new
        (
            GroupKind.Management,
            "管理",
            CategoryKind.Profiles,
            CategoryKind.Repositories,
            CategoryKind.PluginChangelogs,
            CategoryKind.Settings
        )
    ];

    /// <summary>
    /// 检查指定的分组与页面组合是否有效。
    /// </summary>
    /// <param name="groupKind">分组类型。</param>
    /// <param name="categoryKind">页面类型。</param>
    /// <returns>是否有效。</returns>
    public bool IsSelectionValid(GroupKind groupKind, CategoryKind categoryKind)
    {
        var groupIdx = Array.FindIndex(this.GroupList, x => x.GroupKind == groupKind);
        return groupIdx >= 0 && this.GroupList[groupIdx].Categories.Contains(categoryKind);
    }

    /// <summary>
    /// 获取指定分组的默认页面。
    /// </summary>
    /// <param name="groupKind">分组类型。</param>
    /// <returns>默认页面类型。</returns>
    public CategoryKind GetDefaultCategory(GroupKind groupKind)
    {
        var groupIdx = Array.FindIndex(this.GroupList, x => x.GroupKind == groupKind);
        return groupIdx >= 0 && this.GroupList[groupIdx].Categories.Count > 0 ?
                   this.GroupList[groupIdx].Categories[0] :
                   CategoryKind.All;
    }

    /// <summary>
    /// 按分组与页面过滤插件清单。
    /// </summary>
    /// <param name="plugins">待过滤插件清单。</param>
    /// <param name="groupKind">目标分组。</param>
    /// <param name="categoryKind">目标页面。</param>
    /// <returns>过滤后的插件清单。</returns>
    public List<PluginManifest> GetCategoryContent
    (
        IEnumerable<PluginManifest> plugins,
        GroupKind                   groupKind,
        CategoryKind                categoryKind
    )
    {
        var result = new List<PluginManifest>();
        if (!this.IsSelectionValid(groupKind, categoryKind))
            return result;

        result.AddRange(plugins);
        return result;
    }

    /// <summary>
    /// 页面显示信息。
    /// </summary>
    public readonly struct CategoryInfo
    {
        /// <summary>
        /// 页面类型。
        /// </summary>
        public readonly CategoryKind CategoryKind;

        /// <summary>
        /// Initializes a new instance of the <see cref="CategoryInfo"/> struct.
        /// </summary>
        /// <param name="categoryKind">页面类型。</param>
        /// <param name="name">显示名称。</param>
        public CategoryInfo(CategoryKind categoryKind, string name)
        {
            this.CategoryKind = categoryKind;
            this.Name         = name;
        }

        /// <summary>
        /// Gets 显示名称。
        /// </summary>
        public string Name { get; }
    }

    /// <summary>
    /// 侧栏分组信息。
    /// </summary>
    public struct GroupInfo
    {
        /// <summary>
        /// 分组类型。
        /// </summary>
        public GroupKind GroupKind;

        /// <summary>
        /// 包含的页面列表。
        /// </summary>
        public IReadOnlyList<CategoryKind> Categories;

        /// <summary>
        /// Initializes a new instance of the <see cref="GroupInfo"/> struct.
        /// </summary>
        /// <param name="groupKind">分组类型。</param>
        /// <param name="name">显示名称。</param>
        /// <param name="categories">包含的页面类型。</param>
        public GroupInfo(GroupKind groupKind, string name, params CategoryKind[] categories)
        {
            this.GroupKind  = groupKind;
            this.Name       = name;
            this.Categories = [.. categories];
        }

        /// <summary>
        /// Gets 显示名称。
        /// </summary>
        public string Name { get; }
    }
}
