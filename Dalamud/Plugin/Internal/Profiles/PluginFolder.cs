using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Dalamud.Configuration.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 运行时自定义插件文件夹，用于组织、筛选、批处理以及导入/导出分享包。
/// </summary>
internal sealed class PluginFolder
{
    private readonly ProfileManager manager;
    private readonly Lock           folderLock = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginFolder"/> class.
    /// </summary>
    /// <param name="manager">所属管理器。</param>
    /// <param name="model">持久化模型。</param>
    public PluginFolder(ProfileManager manager, PluginFolderModel model)
    {
        this.manager = manager;
        this.Model   = model;
    }

    /// <summary>
    /// Gets 文件夹唯一标识。
    /// </summary>
    public Guid Guid => this.Model.Guid;

    /// <summary>
    /// Gets or sets 文件夹名称。
    /// </summary>
    public string Name
    {
        get
        {
            using (this.folderLock.EnterScope())
                return this.Model.Name;
        }
        set
        {
            using (this.folderLock.EnterScope())
                this.Model.Name = value;

            Service<DalamudConfiguration>.Get().QueueSave();
            this.manager.NotifyDataChanged();
        }
    }

    /// <summary>
    /// Gets 底层持久化模型。
    /// </summary>
    public PluginFolderModel Model { get; }

    /// <summary>
    /// 获取文件夹内所有条目的只读快照。
    /// </summary>
    /// <returns>条目快照数组。</returns>
    public IReadOnlyList<Entry> GetEntriesSnapshot()
    {
        using (this.folderLock.EnterScope())
            return [.. this.Model.Plugins.Select(x => new Entry(x.WorkingPluginId, x.InternalName, x.RepoUrl))];
    }

    /// <summary>
    /// 判断文件夹是否包含指定插件。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="internalName">可选插件内部名称。</param>
    /// <param name="installedIds">当前已安装插件 ID 集合。</param>
    /// <returns>是否包含该插件。</returns>
    public bool ContainsPlugin(Guid workingPluginId, string? internalName = null, IReadOnlySet<Guid>? installedIds = null)
    {
        using (this.folderLock.EnterScope())
        {
            if (workingPluginId != Guid.Empty && this.Model.Plugins.Any(x => x.WorkingPluginId == workingPluginId))
                return true;

            return !internalName.IsNullOrEmpty() && this.Model.Plugins.Any(x => IsStaleMatch(x, internalName, installedIds));
        }
    }

    /// <summary>
    /// 向文件夹添加或更新一个插件条目。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="repoUrl">可选来源仓库地址。</param>
    /// <param name="installedIds">当前已安装插件 ID 集合。</param>
    /// <returns>是否发生了变更。</returns>
    public bool AddOrUpdatePlugin
    (
        Guid                workingPluginId,
        string              internalName,
        string?             repoUrl      = null,
        IReadOnlySet<Guid>? installedIds = null
    )
    {
        if (workingPluginId == Guid.Empty && internalName.IsNullOrEmpty())
            return false;

        var changed = false;

        using (this.folderLock.EnterScope())
        {
            var existing = workingPluginId != Guid.Empty ?
                               this.Model.Plugins.FirstOrDefault(x => x.WorkingPluginId == workingPluginId) :
                               null;

            if (existing != null)
            {
                if (!internalName.IsNullOrEmpty() && existing.InternalName != internalName)
                {
                    existing.InternalName = internalName;
                    changed               = true;
                }

                if (!string.IsNullOrWhiteSpace(repoUrl) && existing.RepoUrl != repoUrl)
                {
                    existing.RepoUrl = repoUrl;
                    changed          = true;
                }

                if (!internalName.IsNullOrEmpty() &&
                    this.Model.Plugins.RemoveAll(x => !ReferenceEquals(x, existing) && IsStaleMatch(x, internalName, installedIds)) > 0)
                    changed = true;
            }
            else if (!internalName.IsNullOrEmpty())
            {
                var staleMatches = this.Model.Plugins.Where(x => IsStaleMatch(x, internalName, installedIds)).ToList();

                if (staleMatches.Count > 0)
                {
                    var target = staleMatches[0];
                    target.WorkingPluginId = workingPluginId;
                    target.InternalName    = internalName;
                    if (!string.IsNullOrWhiteSpace(repoUrl))
                        target.RepoUrl = repoUrl;

                    for (var i = 1; i < staleMatches.Count; i++)
                        this.Model.Plugins.Remove(staleMatches[i]);
                }
                else
                {
                    this.Model.Plugins.Add
                    (
                        new PluginFolderEntryModel
                        {
                            WorkingPluginId = workingPluginId,
                            InternalName    = internalName,
                            RepoUrl = string.IsNullOrWhiteSpace(repoUrl) ?
                                          null :
                                          repoUrl
                        }
                    );
                }

                changed = true;
            }
            else
            {
                this.Model.Plugins.Add
                (
                    new PluginFolderEntryModel
                    {
                        WorkingPluginId = workingPluginId,
                        InternalName    = internalName,
                        RepoUrl = string.IsNullOrWhiteSpace(repoUrl) ?
                                      null :
                                      repoUrl
                    }
                );
                changed = true;
            }
        }

        if (changed)
        {
            Service<DalamudConfiguration>.Get().QueueSave();
            this.manager.NotifyDataChanged();
        }

        return changed;
    }

    /// <summary>
    /// 从文件夹中移除指定插件。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="internalName">可选插件内部名称。</param>
    /// <param name="installedIds">当前已安装插件 ID 集合。</param>
    /// <returns>是否移除了条目。</returns>
    public bool RemovePlugin(Guid workingPluginId, string? internalName = null, IReadOnlySet<Guid>? installedIds = null)
    {
        var removed = 0;

        using (this.folderLock.EnterScope())
        {
            if (workingPluginId != Guid.Empty)
                removed = this.Model.Plugins.RemoveAll(x => x.WorkingPluginId == workingPluginId);

            if (removed == 0 && !internalName.IsNullOrEmpty())
                removed = this.Model.Plugins.RemoveAll(x => IsStaleMatch(x, internalName, installedIds));
        }

        if (removed == 0)
            return false;

        Service<DalamudConfiguration>.Get().QueueSave();
        this.manager.NotifyDataChanged();
        return true;
    }

    /// <summary>
    /// 将空 GUID 的条目按内部名迁移为真实工作 ID 并去重。
    /// </summary>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="newGuid">新的插件工作 ID。</param>
    /// <returns>是否发生了迁移。</returns>
    public bool MigrateEmptyGuid(string internalName, Guid newGuid)
    {
        if (internalName.IsNullOrEmpty() || newGuid == Guid.Empty)
            return false;

        using (this.folderLock.EnterScope())
        {
            var emptyMatches = this.Model.Plugins
                                   .Where
                                   (x => x.WorkingPluginId == Guid.Empty &&
                                         string.Equals(x.InternalName, internalName, StringComparison.OrdinalIgnoreCase)
                                   )
                                   .ToList();
            if (emptyMatches.Count == 0)
                return false;

            var hasExact = this.Model.Plugins.Any(x => x.WorkingPluginId == newGuid);

            if (hasExact)
            {
                foreach (var empty in emptyMatches)
                    this.Model.Plugins.Remove(empty);
            }
            else
            {
                emptyMatches[0].WorkingPluginId = newGuid;
                for (var i = 1; i < emptyMatches.Count; i++)
                    this.Model.Plugins.Remove(emptyMatches[i]);
            }
        }

        Service<DalamudConfiguration>.Get().QueueSave();
        this.manager.NotifyDataChanged();
        return true;
    }

    /// <summary>
    /// 将此文件夹导出为 DP2 分享码。
    /// </summary>
    /// <param name="installedById">已安装插件 ID 查找表。</param>
    /// <param name="installedByInternalName">已安装插件内部名查找表。</param>
    /// <returns>DP2 分享码字符串。</returns>
    public string ExportShareCode
    (
        IReadOnlyDictionary<Guid, LocalPlugin>?         installedById           = null,
        IReadOnlyDictionary<string, List<LocalPlugin>>? installedByInternalName = null
    )
    {
        var entries = this.GetEntriesSnapshot();
        var list    = new List<PluginShareBundle.BundleEntry>(entries.Count);

        foreach (var entry in entries)
        {
            LocalPlugin? resolved = null;
            if (installedById != null && installedByInternalName != null)
                resolved = ProfileManager.ResolveInstalledPlugin(entry.WorkingPluginId, entry.InternalName, installedById, installedByInternalName);

            var internalName = resolved?.Manifest.InternalName ?? entry.InternalName;
            if (string.IsNullOrWhiteSpace(internalName))
                continue;

            var repoUrl = resolved is { IsDev: false } ?
                              resolved.Manifest.InstalledFromUrl :
                              entry.RepoUrl;

            list.Add
            (
                new PluginShareBundle.BundleEntry
                {
                    InternalName = internalName,
                    RepoUrl = string.IsNullOrWhiteSpace(repoUrl) ?
                                  null :
                                  repoUrl
                }
            );
        }

        return PluginShareBundle.Serialize(this.Name, list);
    }

    /// <inheritdoc/>
    public override string ToString() => $"{this.Guid} ({this.Name})";

    private static bool IsStaleMatch
    (
        PluginFolderEntryModel entry,
        string                 internalName,
        IReadOnlySet<Guid>?    installedIds
    ) =>
        string.Equals(entry.InternalName, internalName, StringComparison.OrdinalIgnoreCase) &&
        (entry.WorkingPluginId == Guid.Empty ||
         (installedIds != null && !installedIds.Contains(entry.WorkingPluginId)));

    /// <summary>
    /// 文件夹内单个插件条目的只读快照。
    /// </summary>
    /// <param name="WorkingPluginId">插件工作 ID。</param>
    /// <param name="InternalName">插件内部名称。</param>
    /// <param name="RepoUrl">可选推荐仓库地址。</param>
    internal readonly record struct Entry
    (
        Guid    WorkingPluginId,
        string  InternalName,
        string? RepoUrl
    );
}
