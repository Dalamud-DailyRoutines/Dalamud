using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Dalamud.Configuration.Internal;
using Dalamud.Plugin.Internal.Profiles.Models;
using Dalamud.Utility;
using PluginProfileData = Dalamud.Plugin.Internal.Profiles.Models.PluginProfile;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 运行时插件方案（套装），持有该方案下各插件的启用状态快照。
/// </summary>
internal sealed class PluginProfile
{
    private readonly ProfileManager manager;
    private readonly Lock           profileLock = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginProfile"/> class.
    /// </summary>
    /// <param name="manager">所属方案管理器。</param>
    /// <param name="model">持久化模型。</param>
    public PluginProfile(ProfileManager manager, PluginProfileData model)
    {
        this.manager = manager;
        this.Model   = model;
    }

    /// <summary>
    /// Gets 方案唯一标识。
    /// </summary>
    public Guid GUID => this.Model.GUID;

    /// <summary>
    /// Gets a value indicating whether 此方案为不可删除的内置默认方案。
    /// </summary>
    public bool IsDefault => this.Model.GUID == ProfileManager.DefaultProfileGUID;

    /// <summary>
    /// Gets or sets 方案显示名称。
    /// </summary>
    public string Name
    {
        get
        {
            using (this.profileLock.EnterScope())
                return this.IsDefault ?
                           DEFAULT_NAME :
                           this.Model.Name;
        }
        set
        {
            if (this.IsDefault)
                return;

            using (this.profileLock.EnterScope())
                this.Model.Name = value;

            Service<DalamudConfiguration>.Get().QueueSave();
            this.manager.NotifyDataChanged();
        }
    }

    /// <summary>
    /// Gets 底层持久化模型。
    /// </summary>
    public PluginProfileData Model { get; }

    /// <summary>
    /// 尝试读取指定插件在此方案中的启用状态。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <returns>已记录的状态；未记录时返回 <see langword="null"/>。</returns>
    public bool? TryGetPluginEnabledState(Guid workingPluginID)
    {
        using (this.profileLock.EnterScope())
        {
            var entry = this.Model.Plugins.FirstOrDefault(x => x.WorkingPluginID == workingPluginID);
            return entry?.IsEnabled;
        }
    }

    /// <summary>
    /// 获取此方案中所有处于启用状态的插件工作 ID 集合。
    /// </summary>
    /// <returns>已启用的插件工作 ID 集合。</returns>
    public HashSet<Guid> GetEnabledPluginIDs()
    {
        using (this.profileLock.EnterScope())
        {
            var set = new HashSet<Guid>();

            foreach (var entry in this.Model.Plugins)
            {
                if (entry.WorkingPluginID != Guid.Empty && entry.IsEnabled)
                    set.Add(entry.WorkingPluginID);
            }

            return set;
        }
    }

    /// <summary>
    /// 获取此方案中所有已记录状态的插件工作 ID。
    /// </summary>
    /// <returns>插件工作 ID 数组。</returns>
    public Guid[] GetStoredPluginIDs()
    {
        using (this.profileLock.EnterScope())
            return [.. this.Model.Plugins.Select(x => x.WorkingPluginID)];
    }

    /// <summary>
    /// 获取此方案所有插件条目的只读快照。
    /// </summary>
    /// <returns>条目快照数组。</returns>
    public IReadOnlyList<Entry> GetEntriesSnapshot()
    {
        using (this.profileLock.EnterScope())
            return [.. this.Model.Plugins.Select(x => new Entry(x.WorkingPluginID, x.InternalName, x.IsEnabled))];
    }

    /// <summary>
    /// 设置此方案中某插件的启用状态。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <returns>状态是否发生变化。</returns>
    public bool SetPluginState(Guid workingPluginID, string? internalName, bool enabled)
    {
        if (workingPluginID == Guid.Empty)
            return false;

        var changed = false;

        using (this.profileLock.EnterScope())
        {
            var existing = this.Model.Plugins.FirstOrDefault(x => x.WorkingPluginID == workingPluginID);

            if (existing != null)
            {
                if (existing.IsEnabled != enabled)
                {
                    existing.IsEnabled = enabled;
                    changed            = true;
                }

                if (!internalName.IsNullOrEmpty() && existing.InternalName != internalName)
                {
                    existing.InternalName = internalName;
                    changed               = true;
                }
            }
            else
            {
                this.Model.Plugins.Add
                (
                    new PluginProfileEntry
                    {
                        WorkingPluginID = workingPluginID,
                        InternalName    = internalName,
                        IsEnabled       = enabled
                    }
                );
                changed = true;
            }
        }

        return changed;
    }

    /// <summary>
    /// 从此方案中移除指定插件的状态记录。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <returns>是否移除了记录。</returns>
    public bool RemovePluginState(Guid workingPluginID)
    {
        using (this.profileLock.EnterScope())
            return this.Model.Plugins.RemoveAll(x => x.WorkingPluginID == workingPluginID) > 0;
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

        using (this.profileLock.EnterScope())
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

                return true;
            }

            emptyMatches[0].WorkingPluginID = newGUID;
            for (var i = 1; i < emptyMatches.Count; i++)
                this.Model.Plugins.Remove(emptyMatches[i]);

            return true;
        }
    }

    /// <inheritdoc/>
    public override string ToString() => $"{this.GUID} ({this.Name})";

    /// <summary>
    /// 方案内单个插件状态的只读快照。
    /// </summary>
    /// <param name="WorkingPluginID">插件工作 ID。</param>
    /// <param name="InternalName">插件内部名称。</param>
    /// <param name="IsEnabled">是否启用。</param>
    internal readonly record struct Entry
    (
        Guid    WorkingPluginID,
        string? InternalName,
        bool    IsEnabled
    );

    #region 常量

    public const string DEFAULT_NAME = "默认";

    #endregion
}
