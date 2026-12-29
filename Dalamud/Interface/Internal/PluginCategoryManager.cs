using System.Collections.Generic;
using System.Linq;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Interface.Internal;

/// <summary>
/// Manage category filters for PluginInstallerWindow.
/// </summary>
internal class PluginCategoryManager
{
    /// <summary>
    /// Type of category group.
    /// </summary>
    public enum GroupKind
    {
        /// <summary>
        /// UI group: dev mode only.
        /// </summary>
        DevTools,

        /// <summary>
        /// UI group: installed plugins.
        /// </summary>
        Installed,

        /// <summary>
        /// UI group: plugins that can be installed.
        /// </summary>
        Available,

        /// <summary>
        /// UI group: management pages (presets, repositories, changelogs).
        /// </summary>
        Management
    }

    /// <summary>
    /// Type of category.
    /// </summary>
    public enum CategoryKind
    {
        /// <summary>
        /// All plugins.
        /// </summary>
        All = 0,

        /// <summary>
        /// Plugins currently being tested.
        /// </summary>
        IsTesting = 1,

        /// <summary>
        /// Plugins available for testing.
        /// </summary>
        AvailableForTesting = 2,

        /// <summary>
        /// Plugins that were hidden.
        /// </summary>
        Hidden = 3,

        /// <summary>
        /// Installed dev plugins.
        /// </summary>
        DevInstalled = 10,

        /// <summary>
        /// Icon tester.
        /// </summary>
        IconTester = 11,

        /// <summary>
        /// Changelogs for plugins.
        /// </summary>
        PluginChangelogs = 13,

        /// <summary>
        /// Change plugin profiles.
        /// </summary>
        PluginProfiles = 14,

        /// <summary>
        /// Updateable plugins.
        /// </summary>
        UpdateablePlugins = 15,

        /// <summary>
        /// Enabled plugins.
        /// </summary>
        EnabledPlugins = 16,

        /// <summary>
        /// Disabled plugins.
        /// </summary>
        DisabledPlugins = 17,

        /// <summary>
        /// Incompatible plugins.
        /// </summary>
        IncompatiblePlugins = 18,

        /// <summary>
        /// Favorite plugins.
        /// </summary>
        FavoritePlugins = 19,

        /// <summary>
        /// Plugin repositories management.
        /// </summary>
        Repositories = 20,

        /// <summary>
        /// Plugin installer settings.
        /// </summary>
        Settings = 21
    }

    /// <summary>
    /// Gets the list of all known categories.
    /// </summary>
    public CategoryInfo[] CategoryList { get; } =
    [
        new(CategoryKind.All, "所有"),
        new(CategoryKind.IsTesting, "测试版"),
        new(CategoryKind.AvailableForTesting, "可测试"),
        new(CategoryKind.Hidden, "已隐藏"),
        new(CategoryKind.DevInstalled, "本地插件"),
        new(CategoryKind.IconTester, "图像与图标测试"),
        new(CategoryKind.PluginChangelogs, "插件"),
        new(CategoryKind.PluginProfiles, "插件合集"),
        new(CategoryKind.UpdateablePlugins, "可更新"),
        new(CategoryKind.EnabledPlugins, "已启用"),
        new(CategoryKind.DisabledPlugins, "已禁用"),
        new(CategoryKind.IncompatiblePlugins, "不兼容"),
        new(CategoryKind.FavoritePlugins, "收藏"),
        new(CategoryKind.Repositories, "插件仓库"),
        new(CategoryKind.Settings, "插件设置")
    ];

    /// <summary>
    /// Gets the list of all known UI groups.
    /// </summary>
    public GroupInfo[] GroupList { get; } =
    [
        new(GroupKind.DevTools, "开发工具", CategoryKind.DevInstalled, CategoryKind.IconTester),
        new
        (
            GroupKind.Installed,
            "已安装",
            CategoryKind.All,
            CategoryKind.UpdateablePlugins,
            CategoryKind.EnabledPlugins,
            CategoryKind.DisabledPlugins,
            CategoryKind.FavoritePlugins,
            CategoryKind.IncompatiblePlugins,
            CategoryKind.IsTesting
        ),
        new
        (
            GroupKind.Available,
            "插件库",
            CategoryKind.All,
            CategoryKind.AvailableForTesting,
            CategoryKind.Hidden
        ),
        new
        (
            GroupKind.Management,
            "管理",
            CategoryKind.PluginProfiles,
            CategoryKind.Repositories,
            CategoryKind.PluginChangelogs,
            CategoryKind.Settings
        )

        // order important, used for drawing
    ];

    /// <summary>
    /// Checks whether the specified group and category pair is valid without mutating selection state.
    /// </summary>
    /// <param name="groupKind">Group kind to check.</param>
    /// <param name="categoryKind">Category kind to check.</param>
    /// <returns><see langword="true"/> if valid; otherwise <see langword="false"/>.</returns>
    public bool IsSelectionValid(GroupKind groupKind, CategoryKind categoryKind)
    {
        var groupIdx = Array.FindIndex(this.GroupList, x => x.GroupKind == groupKind);
        return groupIdx >= 0 && this.GroupList[groupIdx].Categories.Contains(categoryKind);
    }

    /// <summary>
    /// Gets the default category for the specified group without mutating selection state.
    /// </summary>
    /// <param name="groupKind">Group kind to inspect.</param>
    /// <returns>The default category, or <see cref="CategoryKind.All"/> if not found.</returns>
    public CategoryKind GetDefaultCategory(GroupKind groupKind)
    {
        var groupIdx = Array.FindIndex(this.GroupList, x => x.GroupKind == groupKind);
        return groupIdx >= 0 && this.GroupList[groupIdx].Categories.Count > 0 ?
                   this.GroupList[groupIdx].Categories[0] :
                   CategoryKind.All;
    }

    /// <summary>
    /// Filters plugins for the specified group and category without mutating selection state or dirty flags.
    /// </summary>
    /// <param name="plugins">Plugins to filter.</param>
    /// <param name="groupKind">Target group kind.</param>
    /// <param name="categoryKind">Target category kind.</param>
    /// <returns>Filtered list of plugins.</returns>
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

        if (groupKind != GroupKind.Available || categoryKind is CategoryKind.All or CategoryKind.Hidden)
        {
            result.AddRange(plugins);
            return result;
        }

        if (categoryKind == CategoryKind.AvailableForTesting)
        {
            foreach (var plugin in plugins)
            {
                if (plugin is RemotePluginManifest { IsTestingExclusive: true } or RemotePluginManifest { IsAvailableForTesting: true })
                    result.Add(plugin);
            }
        }

        return result;
    }

    /// <summary>
    /// Plugin installer category info.
    /// </summary>
    public readonly struct CategoryInfo
    {
        /// <summary>
        /// Unique Id number of category.
        /// </summary>
        public readonly CategoryKind CategoryKind;

        /// <summary>
        /// Initializes a new instance of the <see cref="CategoryInfo"/> struct.
        /// </summary>
        /// <param name="categoryKind">Kind of the category.</param>
        /// <param name="name">显示名称。</param>
        public CategoryInfo(CategoryKind categoryKind, string name)
        {
            this.CategoryKind = categoryKind;
            this.Name         = name;
        }

        /// <summary>
        /// Gets the name of category.
        /// </summary>
        public string Name { get; }
    }

    /// <summary>
    /// Plugin installer UI group, a container for categories.
    /// </summary>
    public struct GroupInfo
    {
        /// <summary>
        /// Type of group.
        /// </summary>
        public GroupKind GroupKind;

        /// <summary>
        /// List of categories in container.
        /// </summary>
        public IReadOnlyList<CategoryKind> Categories;

        /// <summary>
        /// Initializes a new instance of the <see cref="GroupInfo"/> struct.
        /// </summary>
        /// <param name="groupKind">Type of group.</param>
        /// <param name="name">显示名称。</param>
        /// <param name="categories">List of category Ids to hardcode.</param>
        public GroupInfo
        (
            GroupKind             groupKind,
            string                name,
            params CategoryKind[] categories
        )
        {
            this.GroupKind = groupKind;
            this.Name      = name;

            this.Categories = [.. categories];
        }

        /// <summary>
        /// Gets the name of UI group.
        /// </summary>
        public string Name { get; }
    }
}
