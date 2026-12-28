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
    /// First categoryId for tag based categories.
    /// </summary>
    private const int FIRST_TAG_BASED_CATEGORY_ID = 100;

    private Dictionary<PluginManifest, CategoryKind[]> mapPluginCategories = [];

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
        /// UI group: changelog of plugins.
        /// </summary>
        Changelog,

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
        /// Changelogs for Dalamud.
        /// </summary>
        DalamudChangelogs = 12,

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
        /// Plugins tagged as "other".
        /// </summary>
        Other = FIRST_TAG_BASED_CATEGORY_ID + 0,

        /// <summary>
        /// Plugins tagged as "jobs".
        /// </summary>
        Jobs = FIRST_TAG_BASED_CATEGORY_ID + 1,

        /// <summary>
        /// Plugins tagged as "ui".
        /// </summary>
        Ui = FIRST_TAG_BASED_CATEGORY_ID + 2,

        /// <summary>
        /// Plugins tagged as "minigames".
        /// </summary>
        MiniGames = FIRST_TAG_BASED_CATEGORY_ID + 3,

        /// <summary>
        /// Plugins tagged as "inventory".
        /// </summary>
        Inventory = FIRST_TAG_BASED_CATEGORY_ID + 4,

        /// <summary>
        /// Plugins tagged as "sound".
        /// </summary>
        Sound = FIRST_TAG_BASED_CATEGORY_ID + 5,

        /// <summary>
        /// Plugins tagged as "social".
        /// </summary>
        Social = FIRST_TAG_BASED_CATEGORY_ID + 6,

        /// <summary>
        /// Plugins tagged as "utility".
        /// </summary>
        Utility = FIRST_TAG_BASED_CATEGORY_ID + 7
    }

    /// <summary>
    /// Gets the list of all known categories.
    /// </summary>
    public CategoryInfo[] CategoryList { get; } =
    [
        new(CategoryKind.All, "special.all", "所有"),
        new(CategoryKind.IsTesting, "special.isTesting", "测试版", CategoryInfo.AppearCondition.DoPluginTest),
        new(CategoryKind.AvailableForTesting, "special.availableForTesting", "可测试", CategoryInfo.AppearCondition.DoPluginTest),
        new(CategoryKind.Hidden, "special.hidden", "已隐藏", CategoryInfo.AppearCondition.AnyHiddenPlugins),
        new(CategoryKind.DevInstalled, "special.devInstalled", "本地插件"),
        new(CategoryKind.IconTester, "special.devIconTester", "图像与图标测试"),
        new(CategoryKind.DalamudChangelogs, "special.dalamud", "Dalamud"),
        new(CategoryKind.PluginChangelogs, "special.plugins", "插件"),
        new(CategoryKind.PluginProfiles, "special.profiles", "插件合集"),
        new(CategoryKind.UpdateablePlugins, "special.updateable", "可更新"),
        new(CategoryKind.EnabledPlugins, "special.enabled", "已启用"),
        new(CategoryKind.DisabledPlugins, "special.disabled", "已禁用"),
        new(CategoryKind.IncompatiblePlugins, "special.incompatible", "不兼容"),
        new(CategoryKind.FavoritePlugins, "special.favorite", "收藏"),
        new(CategoryKind.Repositories, "special.repositories", "插件仓库"),

        // Tag-driven categories
        new(CategoryKind.Other, "other", "其他"),
        new(CategoryKind.Jobs, "jobs", "职业"),
        new(CategoryKind.Ui, "ui", "界面"),
        new(CategoryKind.MiniGames, "minigames", "小游戏"),
        new(CategoryKind.Inventory, "inventory", "背包"),
        new(CategoryKind.Sound, "sound", "音效"),
        new(CategoryKind.Social, "social", "社交"),
        new(CategoryKind.Utility, "utility", "实用工具")

        // order doesn't matter, all tag driven categories should have Id >= FIRST_TAG_BASED_CATEGORY_ID
    ];

    /// <summary>
    /// Gets the list of all known UI groups.
    /// </summary>
    public GroupInfo[] GroupList
    {
        get => this.groupListSnapshot;
    }

    private volatile GroupInfo[] groupListSnapshot =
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
        new(GroupKind.Available, "插件库", CategoryKind.All),
        new
        (
            GroupKind.Management,
            "管理",
            CategoryKind.PluginProfiles,
            CategoryKind.Repositories,
            CategoryKind.PluginChangelogs
        )

        // order important, used for drawing
    ];

    /// <summary>
    /// Rebuild available categories based on currently available plugins.
    /// </summary>
    /// <param name="availablePlugins">list of all available plugin manifests to install.</param>
    public void BuildCategories
    (
        IEnumerable<RemotePluginManifest> availablePlugins
    )
    {
        // rebuild map plugin name -> categoryIds
        this.mapPluginCategories.Clear();

        var categoryList       = new List<CategoryKind>();
        var allCategoryIndices = new List<int>();

        foreach (var manifest in availablePlugins)
        {
            categoryList.Clear();

            var pluginCategoryTags = manifest.CategoryTags;

            if (pluginCategoryTags != null)
            {
                foreach (var tag in pluginCategoryTags)
                {
                    // only tags from whitelist can be accepted
                    var matchIdx = Array.FindIndex(this.CategoryList, x => x.Tag.Equals(tag, StringComparison.InvariantCultureIgnoreCase));

                    if (matchIdx >= 0)
                    {
                        var categoryKind = this.CategoryList[matchIdx].CategoryKind;

                        if ((int)categoryKind >= FIRST_TAG_BASED_CATEGORY_ID)
                        {
                            categoryList.Add(categoryKind);

                            if (!allCategoryIndices.Contains(matchIdx))
                            {
                                allCategoryIndices.Add(matchIdx);
                            }
                        }
                    }
                }
            }

            if (manifest.IsTestingExclusive || manifest.IsAvailableForTesting)
                categoryList.Add(CategoryKind.AvailableForTesting);

            // always add, even if empty
            this.mapPluginCategories.Add(manifest, [.. categoryList]);
        }

        // 按显示名称排序分类。
        allCategoryIndices.Sort((idxX, idxY) => StringComparer.Ordinal.Compare(this.CategoryList[idxX].Name, this.CategoryList[idxY].Name));
        allCategoryIndices.Insert(0, 2); // "Available for testing"

        // rebuild all categories in group, leaving first entry = All intact and always on top
        var currentGroups = this.groupListSnapshot;
        var nextGroups    = new GroupInfo[currentGroups.Length];
        for (var i = 0; i < currentGroups.Length; i++)
        {
            var group = currentGroups[i];
            if (group.GroupKind == GroupKind.Available)
            {
                var updatedCategories = new CategoryKind[allCategoryIndices.Count + 2];
                updatedCategories[0] = CategoryKind.All;
                for (var j = 0; j < allCategoryIndices.Count; j++)
                    updatedCategories[j + 1] = this.CategoryList[allCategoryIndices[j]].CategoryKind;

                updatedCategories[^1] = CategoryKind.Hidden;
                nextGroups[i] = new GroupInfo(group.GroupKind, group.Name, updatedCategories);
            }
            else
            {
                nextGroups[i] = group;
            }
        }

        this.groupListSnapshot = nextGroups;
    }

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
        return groupIdx >= 0 && this.GroupList[groupIdx].Categories.Count > 0
                   ? this.GroupList[groupIdx].Categories[0]
                   : CategoryKind.All;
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

        if (this.IsSelectionValid(groupKind, categoryKind))
        {
            var includeAll = categoryKind == CategoryKind.All    ||
                             categoryKind == CategoryKind.Hidden ||
                             groupKind    != GroupKind.Available;

            if (includeAll)
            {
                result.AddRange(plugins);
            }
            else
            {
                var selectedCategoryInfo = Array.Find(this.CategoryList, x => x.CategoryKind == categoryKind);

                foreach (var plugin in plugins)
                {
                    if (this.mapPluginCategories.TryGetValue(plugin, out var pluginCategoryIds))
                    {
                        var matchIdx = Array.IndexOf(pluginCategoryIds, selectedCategoryInfo.CategoryKind);

                        if (matchIdx >= 0)
                        {
                            result.Add(plugin);
                        }
                    }
                    else if ((int)selectedCategoryInfo.CategoryKind                                                    >= FIRST_TAG_BASED_CATEGORY_ID &&
                             plugin.CategoryTags?.Contains(selectedCategoryInfo.Tag, StringComparer.OrdinalIgnoreCase) == true)
                    {
                        result.Add(plugin);
                    }
                }
            }
        }

        return result;
    }

    /// <summary>
    /// Computes category highlights for the matching plugins without mutating internal highlight state.
    /// </summary>
    /// <param name="matchingPlugins">Plugins whose categories should be highlighted.</param>
    /// <returns>Array of distinct highlighted categories.</returns>
    public CategoryKind[] ComputeCategoryHighlights
    (
        IEnumerable<PluginManifest> matchingPlugins
    )
    {
        ArgumentNullException.ThrowIfNull(matchingPlugins);

        var highlights = new List<CategoryKind>();

        foreach (var entry in matchingPlugins)
        {
            if (this.mapPluginCategories.TryGetValue(entry, out var pluginCategories))
            {
                foreach (var categoryKind in pluginCategories)
                {
                    if (!highlights.Contains(categoryKind))
                    {
                        highlights.Add(categoryKind);
                    }
                }
            }
        }

        return [.. highlights];
    }

    /// <summary>
    /// Plugin installer category info.
    /// </summary>
    public struct CategoryInfo
    {
        /// <summary>
        /// Unique Id number of category, tag match based should be greater of equal <see cref="FIRST_TAG_BASED_CATEGORY_ID"/>.
        /// </summary>
        public CategoryKind CategoryKind;

        /// <summary>
        /// Tag from plugin manifest to match.
        /// </summary>
        public string Tag;

        /// <summary>
        /// Initializes a new instance of the <see cref="CategoryInfo"/> struct.
        /// </summary>
        /// <param name="categoryKind">Kind of the category.</param>
        /// <param name="tag">Tag to match.</param>
        /// <param name="name">显示名称。</param>
        /// <param name="condition">Condition to be checked when deciding whether this category should be shown.</param>
        public CategoryInfo
        (
            CategoryKind    categoryKind,
            string          tag,
            string          name,
            AppearCondition condition = AppearCondition.None
        )
        {
            this.CategoryKind = categoryKind;
            this.Tag          = tag;
            this.Name         = name;
            this.Condition    = condition;
        }

        /// <summary>
        /// Conditions for categories.
        /// </summary>
        public enum AppearCondition
        {
            /// <summary>
            /// Check no conditions.
            /// </summary>
            None,

            /// <summary>
            /// Check if plugin testing is enabled.
            /// </summary>
            DoPluginTest,

            /// <summary>
            /// Check if there are any hidden plugins.
            /// </summary>
            AnyHiddenPlugins
        }

        /// <summary>
        /// Gets or sets the condition to be checked when rendering.
        /// </summary>
        public AppearCondition Condition { get; set; }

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
            GroupKind                        groupKind,
            string                           name,
            params IEnumerable<CategoryKind> categories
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
