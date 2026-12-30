using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Dalamud.Configuration.Internal;
using Dalamud.Plugin.Internal.Profiles.Models;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;
using PluginFolderData = Dalamud.Plugin.Internal.Profiles.Models.PluginFolder;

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
    public PluginFolder(ProfileManager manager, PluginFolderData model)
    {
        this.manager = manager;
        this.Model   = model;
    }

    /// <summary>
    /// Gets 文件夹唯一标识。
    /// </summary>
    public Guid GUID => this.Model.GUID;

    /// <summary>
    /// Gets 文件夹名称。
    /// </summary>
    public string Name
    {
        get
        {
            using (this.folderLock.EnterScope())
                return this.Model.Name;
        }
    }

    /// <summary>
    /// 设置文件夹名称（由 <see cref="ProfileManager"/> 在校验唯一性后调用）。
    /// </summary>
    /// <param name="name">新名称。</param>
    internal void SetName(string name)
    {
        using (this.folderLock.EnterScope())
            this.Model.Name = name;
    }

    /// <summary>
    /// Gets 底层持久化模型。
    /// </summary>
    public PluginFolderData Model { get; }

    /// <summary>
    /// 获取文件夹内所有条目的只读快照。
    /// </summary>
    /// <returns>条目快照数组。</returns>
    public IReadOnlyList<Entry> GetEntriesSnapshot()
    {
        using (this.folderLock.EnterScope())
            return [.. this.Model.Plugins.Select(x => new Entry(x.WorkingPluginID, x.InternalName, x.RepoURL))];
    }

    /// <summary>
    /// 判断文件夹是否包含指定插件。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">可选插件内部名称。</param>
    /// <param name="installedIDs">当前已安装插件 ID 集合。</param>
    /// <returns>是否包含该插件。</returns>
    public bool ContainsPlugin(Guid workingPluginID, string? internalName = null, IReadOnlySet<Guid>? installedIDs = null)
    {
        using (this.folderLock.EnterScope())
        {
            if (workingPluginID != Guid.Empty && this.Model.Plugins.Any(x => x.WorkingPluginID == workingPluginID))
                return true;

            return !internalName.IsNullOrEmpty() && this.Model.Plugins.Any(x => IsStaleMatch(x, internalName, installedIDs));
        }
    }

    /// <summary>
    /// 向文件夹添加或更新一个插件条目。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="repoURL">可选来源仓库地址。</param>
    /// <param name="installedIDs">当前已安装插件 ID 集合。</param>
    /// <returns>是否发生了变更。</returns>
    public bool AddOrUpdatePlugin
    (
        Guid                workingPluginID,
        string              internalName,
        string?             repoURL      = null,
        IReadOnlySet<Guid>? installedIDs = null
    )
    {
        if (workingPluginID == Guid.Empty && internalName.IsNullOrEmpty())
            return false;

        var changed = false;

        using (this.folderLock.EnterScope())
        {
            var existing = workingPluginID != Guid.Empty ?
                               this.Model.Plugins.FirstOrDefault(x => x.WorkingPluginID == workingPluginID) :
                               null;

            if (existing != null)
            {
                if (!internalName.IsNullOrEmpty() && existing.InternalName != internalName)
                {
                    existing.InternalName = internalName;
                    changed               = true;
                }

                if (!string.IsNullOrWhiteSpace(repoURL) && existing.RepoURL != repoURL)
                {
                    existing.RepoURL = repoURL;
                    changed          = true;
                }

                if (!internalName.IsNullOrEmpty() &&
                    this.Model.Plugins.RemoveAll(x => !ReferenceEquals(x, existing) && IsStaleMatch(x, internalName, installedIDs)) > 0)
                    changed = true;
            }
            else if (!internalName.IsNullOrEmpty())
            {
                var staleMatches = this.Model.Plugins.Where(x => IsStaleMatch(x, internalName, installedIDs)).ToList();

                if (staleMatches.Count > 0)
                {
                    var target = staleMatches[0];
                    target.WorkingPluginID = workingPluginID;
                    target.InternalName    = internalName;
                    if (!string.IsNullOrWhiteSpace(repoURL))
                        target.RepoURL = repoURL;

                    for (var i = 1; i < staleMatches.Count; i++)
                        this.Model.Plugins.Remove(staleMatches[i]);
                }
                else
                {
                    this.Model.Plugins.Add
                    (
                        new PluginFolderEntry
                        {
                            WorkingPluginID = workingPluginID,
                            InternalName    = internalName,
                            RepoURL = string.IsNullOrWhiteSpace(repoURL) ?
                                          null :
                                          repoURL
                        }
                    );
                }

                changed = true;
            }
            else
            {
                this.Model.Plugins.Add
                (
                    new PluginFolderEntry
                    {
                        WorkingPluginID = workingPluginID,
                        InternalName    = internalName,
                        RepoURL = string.IsNullOrWhiteSpace(repoURL) ?
                                      null :
                                      repoURL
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
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">可选插件内部名称。</param>
    /// <param name="installedIDs">当前已安装插件 ID 集合。</param>
    /// <returns>是否移除了条目。</returns>
    public bool RemovePlugin(Guid workingPluginID, string? internalName = null, IReadOnlySet<Guid>? installedIDs = null)
    {
        var removed = 0;

        using (this.folderLock.EnterScope())
        {
            if (workingPluginID != Guid.Empty)
                removed = this.Model.Plugins.RemoveAll(x => x.WorkingPluginID == workingPluginID);

            if (removed == 0 && !internalName.IsNullOrEmpty())
                removed = this.Model.Plugins.RemoveAll(x => IsStaleMatch(x, internalName, installedIDs));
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
    /// <param name="newGUID">新的插件工作 ID。</param>
    /// <returns>是否发生了迁移。</returns>
    public bool MigrateEmptyGUID(string internalName, Guid newGUID)
    {
        if (internalName.IsNullOrEmpty() || newGUID == Guid.Empty)
            return false;

        using (this.folderLock.EnterScope())
        {
            var emptyMatches = this.Model.Plugins
                                   .Where
                                   (x => x.WorkingPluginID == Guid.Empty &&
                                         string.Equals(x.InternalName, internalName, StringComparison.OrdinalIgnoreCase)
                                   )
                                   .ToList();
            if (emptyMatches.Count == 0)
                return false;

            var hasExact = this.Model.Plugins.Any(x => x.WorkingPluginID == newGUID);

            if (hasExact)
            {
                foreach (var empty in emptyMatches)
                    this.Model.Plugins.Remove(empty);
            }
            else
            {
                emptyMatches[0].WorkingPluginID = newGUID;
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
    /// <param name="installedByID">已安装插件 ID 查找表。</param>
    /// <param name="installedByInternalName">已安装插件内部名查找表。</param>
    /// <returns>DP2 分享码字符串。</returns>
    public string ExportShareCode
    (
        IReadOnlyDictionary<Guid, LocalPlugin>?         installedByID           = null,
        IReadOnlyDictionary<string, List<LocalPlugin>>? installedByInternalName = null
    )
    {
        var entries = this.GetEntriesSnapshot();
        var list    = new List<PluginShareBundle.BundleEntry>(entries.Count);

        foreach (var entry in entries)
        {
            LocalPlugin? resolved = null;
            if (installedByID != null && installedByInternalName != null)
                resolved = ProfileManager.ResolveInstalledPlugin(entry.WorkingPluginID, entry.InternalName, installedByID, installedByInternalName);

            var internalName = resolved?.Manifest.InternalName ?? entry.InternalName;
            if (string.IsNullOrWhiteSpace(internalName))
                continue;

            var repoURL = resolved is { IsDev: false } ?
                              resolved.Manifest.InstalledFromUrl :
                              entry.RepoURL;

            list.Add
            (
                new PluginShareBundle.BundleEntry
                {
                    InternalName = internalName,
                    RepoURL = string.IsNullOrWhiteSpace(repoURL) ?
                                  null :
                                  repoURL
                }
            );
        }

        return PluginShareBundle.Serialize(this.Name, list);
    }

    /// <inheritdoc/>
    public override string ToString() => $"{this.GUID} ({this.Name})";

    private static bool IsStaleMatch
    (
        PluginFolderEntry   entry,
        string              internalName,
        IReadOnlySet<Guid>? installedIDs
    ) =>
        string.Equals(entry.InternalName, internalName, StringComparison.OrdinalIgnoreCase) &&
        (entry.WorkingPluginID == Guid.Empty ||
         (installedIDs != null && !installedIDs.Contains(entry.WorkingPluginID)));

    /// <summary>
    /// 文件夹内单个插件条目的只读快照。
    /// </summary>
    /// <param name="WorkingPluginID">插件工作 ID。</param>
    /// <param name="InternalName">插件内部名称。</param>
    /// <param name="RepoURL">可选推荐仓库地址。</param>
    internal readonly record struct Entry
    (
        Guid    WorkingPluginID,
        string  InternalName,
        string? RepoURL
    );
}
