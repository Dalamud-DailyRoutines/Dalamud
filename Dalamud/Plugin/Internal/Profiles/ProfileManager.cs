using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Player;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;
using FFXIVClientStructs.FFXIV.Client.UI.Agent;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 负责管理插件方案（单选套装）、角色 1 对 1 方案绑定以及自定义插件文件夹。
/// </summary>
[ServiceManager.BlockingEarlyLoadedService($"Data provider for {nameof(PluginManager)}.")]
internal sealed partial class ProfileManager : IServiceType
{
    private static readonly ModuleLog            Log          = ModuleLog.Create<ProfileManager>();
    private static readonly ProfilePluginSummary EmptySummary = new(false, 0, []);

    private readonly DalamudConfiguration               config;
    private readonly List<PluginProfile>                profiles          = [];
    private readonly List<PluginFolder>                 folders           = [];
    private readonly List<CharacterProfileBindingModel> characterBindings = [];
    private readonly Lock                               dataLock          = new();
    private readonly Lock                               summaryLock       = new();
    private readonly SemaphoreSlim                      applySemaphore    = new(1, 1);

    private PluginProfile   activeProfile;
    private long            summaryGeneration;
    private SummarySnapshot summarySnapshot = new(-1, []);

    /// <summary>
    /// Initializes a new instance of the <see cref="ProfileManager"/> class.
    /// </summary>
    /// <param name="config">Dalamud 配置实例。</param>
    [ServiceManager.ServiceConstructor]
    public ProfileManager(DalamudConfiguration config)
    {
        this.config        = config;
        this.activeProfile = this.LoadFromConfigInitially();
    }

    /// <summary>
    /// 当方案、角色绑定、文件夹或插件启用状态变更时触发。
    /// </summary>
    public event Action? OnProfilesChanged;

    /// <summary>
    /// Gets 所有插件方案的只读快照（始终包含内置默认方案）。
    /// </summary>
    public IReadOnlyList<PluginProfile> Profiles
    {
        get
        {
            using (this.dataLock.EnterScope())
                return [.. this.profiles];
        }
    }

    /// <summary>
    /// Gets 当前生效的插件方案。
    /// </summary>
    public PluginProfile ActiveProfile
    {
        get
        {
            using (this.dataLock.EnterScope())
                return this.activeProfile;
        }
    }

    /// <summary>
    /// Gets 当前生效方案的 GUID。
    /// </summary>
    public Guid ActiveProfileGuid => this.ActiveProfile.Guid;

    /// <summary>
    /// Gets 所有自定义文件夹的只读快照。
    /// </summary>
    public IReadOnlyList<PluginFolder> Folders
    {
        get
        {
            using (this.dataLock.EnterScope())
                return [.. this.folders];
        }
    }

    /// <summary>
    /// Gets 所有角色与方案绑定关系的只读快照。
    /// </summary>
    public IReadOnlyList<CharacterBinding> CharacterBindings
    {
        get
        {
            using (this.dataLock.EnterScope())
                return [.. this.characterBindings.Select(x => new CharacterBinding(x.ContentId, x.DisplayName, x.ServerName, x.ProfileGuid))];
        }
    }

    /// <summary>
    /// Gets a value indicating whether 是否配置了任意角色绑定。
    /// </summary>
    public bool HasAnyCharacterBindings
    {
        get
        {
            using (this.dataLock.EnterScope())
                return this.characterBindings.Count > 0;
        }
    }

    /// <summary>
    /// Gets a value indicating whether 正在批量切换或应用插件运行状态。
    /// </summary>
    public bool IsBusy => this.applySemaphore.CurrentCount == 0;

    /// <summary>
    /// 获取当前已登录角色或大厅选中角色的 ContentId。
    /// </summary>
    /// <returns>角色 ContentId；不可用时返回 <see langword="null"/>。</returns>
    public static unsafe ulong? FindApplicableContentIdFromGameState()
    {
        var cid = Service<PlayerState>.GetNullable()?.ContentId;
        if (cid != null && cid != 0)
            return cid;

        var agentLobby = AgentLobby.Instance();
        if (agentLobby != null && agentLobby->HoveredCharacterContentId != 0)
            return agentLobby->HoveredCharacterContentId;

        return null;
    }

    /// <summary>
    /// 为已安装插件构建按工作 ID 与内部名索引的查找表。
    /// </summary>
    /// <param name="installed">已安装插件集合。</param>
    /// <returns>双键查找表。</returns>
    public static (Dictionary<Guid, LocalPlugin> ById, Dictionary<string, List<LocalPlugin>> ByInternalName) BuildInstalledLookups
    (
        IEnumerable<LocalPlugin> installed
    )
    {
        var byId           = new Dictionary<Guid, LocalPlugin>();
        var byInternalName = new Dictionary<string, List<LocalPlugin>>(StringComparer.OrdinalIgnoreCase);

        foreach (var plugin in installed)
        {
            var id = plugin.EffectiveWorkingPluginId;
            if (id != Guid.Empty)
                byId.TryAdd(id, plugin);

            var name = plugin.Manifest.InternalName;
            if (string.IsNullOrEmpty(name))
                continue;

            if (!byInternalName.TryGetValue(name, out var candidates))
            {
                candidates           = [];
                byInternalName[name] = candidates;
            }

            candidates.Add(plugin);
        }

        return (byId, byInternalName);
    }

    /// <summary>
    /// 将工作 ID 与内部名解析为已安装插件（优先匹配 ID，缺失时按内部名回退匹配）。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="installedById">按 ID 索引的查找表。</param>
    /// <param name="installedByInternalName">按内部名索引的查找表。</param>
    /// <returns>匹配的已安装插件；未找到时返回 <see langword="null"/>。</returns>
    public static LocalPlugin? ResolveInstalledPlugin
    (
        Guid                                           workingPluginId,
        string?                                        internalName,
        IReadOnlyDictionary<Guid, LocalPlugin>         installedById,
        IReadOnlyDictionary<string, List<LocalPlugin>> installedByInternalName
    )
    {
        if (workingPluginId != Guid.Empty && installedById.TryGetValue(workingPluginId, out var exact))
            return exact;

        if (!string.IsNullOrEmpty(internalName) && installedByInternalName.TryGetValue(internalName, out var candidates))
        {
            var regular = candidates.FirstOrDefault(p => !p.IsDev);
            if (regular != null)
                return regular;

            if (candidates.Count == 1)
                return candidates[0];
        }

        return null;
    }

    /// <summary>
    /// 标记摘要缓存失效并触发 <see cref="OnProfilesChanged"/>。
    /// </summary>
    public void NotifyDataChanged()
    {
        Interlocked.Increment(ref this.summaryGeneration);
        this.OnProfilesChanged?.InvokeSafely();
    }

    /// <summary>
    /// 无锁读取某插件在当前生效方案中是否期望启用。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <returns>是否期望启用。</returns>
    public bool GetWantStateFast(Guid workingPluginId) =>
        this.GetOrRebuildSummaryCache().TryGetValue(workingPluginId, out var summary) && summary.IsWanted;

    /// <summary>
    /// 获取某插件的缓存摘要（当前方案期望状态及所属文件夹）。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <returns>插件摘要。</returns>
    public ProfilePluginSummary GetPluginProfileSummary(Guid workingPluginId) =>
        this.GetOrRebuildSummaryCache().GetValueOrDefault(workingPluginId, EmptySummary);

    /// <summary>
    /// 判断某插件是否属于任意自定义文件夹。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <returns>是否在任意自定义文件夹中。</returns>
    public bool IsInAnyCustomFolder(Guid workingPluginId) =>
        this.GetPluginProfileSummary(workingPluginId).FolderCount > 0;

    /// <summary>
    /// 尝试读取某插件在当前生效方案中已记录的启用状态。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <returns>已记录状态；未记录时返回 <see langword="null"/>。</returns>
    public bool? TryGetPluginEnabledState(Guid workingPluginId) =>
        this.ActiveProfile.TryGetPluginEnabledState(workingPluginId);

    /// <summary>
    /// 获取所有方案中记录过状态的插件工作 ID 集合。
    /// </summary>
    /// <returns>插件工作 ID 列表。</returns>
    public IReadOnlyList<Guid> GetStoredPluginStateIds()
    {
        var ids = new HashSet<Guid>();

        foreach (var profile in this.Profiles)
        {
            foreach (var id in profile.GetStoredPluginIds())
                ids.Add(id);
        }

        return [.. ids];
    }

    /// <summary>
    /// 读取某插件在当前生效方案中的期望状态，若尚未记录则按默认值写入。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="defaultState">未记录时的默认状态。</param>
    /// <param name="addIfNotDeclared">是否自动持久化默认状态。</param>
    /// <returns>是否期望启用。</returns>
    public Task<bool> GetWantStateAsync(Guid workingPluginId, string? internalName, bool defaultState, bool addIfNotDeclared = true)
    {
        var active = this.ActiveProfile;
        var stored = active.TryGetPluginEnabledState(workingPluginId);
        if (stored.HasValue)
            return Task.FromResult(stored.Value);

        if (addIfNotDeclared && workingPluginId != Guid.Empty)
        {
            if (active.SetPluginState(workingPluginId, internalName, defaultState))
            {
                Log.Verbose
                    ("{Guid}({InternalName}) was not in active profile {Profile}, adding with {Default}", workingPluginId, internalName, active, defaultState);
                this.config.QueueSave();
                this.NotifyDataChanged();
            }

            return Task.FromResult(defaultState);
        }

        return Task.FromResult(false);
    }

    /// <summary>
    /// 在当前生效方案中设置某插件的启用状态，并可选立即应用运行态。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <param name="apply">是否立即加载/卸载插件。</param>
    /// <returns>异步任务。</returns>
    public async Task SetPluginEnabledStateAsync(Guid workingPluginId, string? internalName, bool enabled, bool apply = false)
    {
        if (workingPluginId == Guid.Empty)
            return;

        var changed = this.ActiveProfile.SetPluginState(workingPluginId, internalName, enabled);

        if (changed)
        {
            this.config.QueueSave();
            this.NotifyDataChanged();
        }

        if (apply)
        {
            var pm              = Service<PluginManager>.Get();
            var installedPlugin = pm.InstalledPlugins.FirstOrDefault(x => x.EffectiveWorkingPluginId == workingPluginId);
            if (installedPlugin != null)
                await pm.ApplyPluginRunningStateAsync(installedPlugin, enabled, PluginLoadReason.Installer).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// 将某插件在所有方案中统一设为启用或禁用，并应用到当前运行态。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <returns>异步任务。</returns>
    public async Task SetPluginEnabledInAllProfilesAsync(Guid workingPluginId, string? internalName, bool enabled)
    {
        if (workingPluginId == Guid.Empty)
            return;

        var anyChanged = false;
        foreach (var profile in this.Profiles)
            anyChanged |= profile.SetPluginState(workingPluginId, internalName, enabled);

        if (anyChanged)
        {
            this.config.QueueSave();
            this.NotifyDataChanged();
        }

        var pm              = Service<PluginManager>.Get();
        var installedPlugin = pm.InstalledPlugins.FirstOrDefault(x => x.EffectiveWorkingPluginId == workingPluginId);
        if (installedPlugin != null)
            await pm.ApplyPluginRunningStateAsync(installedPlugin, enabled, PluginLoadReason.Installer).ConfigureAwait(false);
    }

    /// <summary>
    /// 从所有方案中移除已卸载插件的状态记录。
    /// </summary>
    /// <param name="workingPluginId">插件工作 ID。</param>
    public void RemovePluginEnabledState(Guid workingPluginId)
    {
        var anyRemoved = false;
        foreach (var profile in this.Profiles)
            anyRemoved |= profile.RemovePluginState(workingPluginId);

        if (anyRemoved)
        {
            this.config.QueueSave();
            this.NotifyDataChanged();
        }
    }

    /// <summary>
    /// 创建新的插件方案（可选复制指定源方案的开关快照）。
    /// </summary>
    /// <param name="name">方案名称。</param>
    /// <param name="copyFrom">可选的源方案；为空时创建空白方案。</param>
    /// <returns>新建的方案实例。</returns>
    public PluginProfile CreateProfile(string? name = null, PluginProfile? copyFrom = null)
    {
        PluginProfile created;

        using (this.dataLock.EnterScope())
        {
            var baseName = name.IsNullOrWhitespace() ?
                               "新方案" :
                               name.Trim();
            var model = new PluginProfileModel
            {
                Guid = Guid.NewGuid(),
                Name = this.GenerateUniqueProfileNameLocked(baseName)
            };

            if (copyFrom != null)
            {
                foreach (var entry in copyFrom.GetEntriesSnapshot())
                {
                    model.Plugins.Add
                    (
                        new PluginProfileEntryModel
                        {
                            WorkingPluginID = entry.WorkingPluginId,
                            InternalName    = entry.InternalName,
                            IsEnabled       = entry.IsEnabled
                        }
                    );
                }
            }

            this.config.PluginProfiles.Add(model);
            created = new PluginProfile(this, model);
            this.profiles.Add(created);
        }

        this.config.QueueSave();
        this.NotifyDataChanged();
        return created;
    }

    /// <summary>
    /// 根据指定已启用的插件集合创建新方案（集合外的已安装插件记为禁用）。
    /// </summary>
    /// <param name="name">方案名称。</param>
    /// <param name="enabledPlugins">该方案需要启用的插件集合。</param>
    /// <returns>新建的方案实例。</returns>
    public PluginProfile CreateProfileFromEnabledPlugins(string? name, IEnumerable<LocalPlugin> enabledPlugins)
    {
        var enabledIds = enabledPlugins.Select(p => p.EffectiveWorkingPluginId).Where(id => id != Guid.Empty).ToHashSet();
        var installed  = Service<PluginManager>.GetNullable()?.InstalledPlugins ?? [];

        PluginProfile created;

        using (this.dataLock.EnterScope())
        {
            var baseName = name.IsNullOrWhitespace() ?
                               "新方案" :
                               name.Trim();
            var model = new PluginProfileModel
            {
                Guid = Guid.NewGuid(),
                Name = this.GenerateUniqueProfileNameLocked(baseName)
            };

            foreach (var plugin in installed)
            {
                var id = plugin.EffectiveWorkingPluginId;
                if (id == Guid.Empty)
                    continue;

                model.Plugins.Add
                (
                    new PluginProfileEntryModel
                    {
                        WorkingPluginID = id,
                        InternalName    = plugin.Manifest.InternalName,
                        IsEnabled       = enabledIds.Contains(id)
                    }
                );
            }

            this.config.PluginProfiles.Add(model);
            created = new PluginProfile(this, model);
            this.profiles.Add(created);
        }

        this.config.QueueSave();
        this.NotifyDataChanged();
        return created;
    }

    /// <summary>
    /// 重命名自定义方案。
    /// </summary>
    /// <param name="profileGuid">方案 GUID。</param>
    /// <param name="newName">新名称。</param>
    /// <returns>是否成功。</returns>
    public bool RenameProfile(Guid profileGuid, string newName)
    {
        var trimmed = newName.Trim();
        if (trimmed.Length == 0 || profileGuid == DefaultProfileGUID)
            return false;

        var profile = this.FindProfile(profileGuid);
        if (profile == null)
            return false;

        profile.Name = trimmed;
        return true;
    }

    /// <summary>
    /// 删除自定义方案；若正在使用该方案则自动切换回默认方案并应用差集。
    /// </summary>
    /// <param name="profileGuid">方案 GUID。</param>
    /// <returns>异步任务，返回是否删除成功。</returns>
    public async Task<bool> DeleteProfileAsync(Guid profileGuid)
    {
        if (profileGuid == DefaultProfileGUID)
            return false;

        bool wasActive;

        using (this.dataLock.EnterScope())
        {
            var target = this.profiles.FirstOrDefault(x => x.Guid == profileGuid);
            if (target == null)
                return false;

            wasActive = ReferenceEquals(this.activeProfile, target);
            this.profiles.Remove(target);
            this.config.PluginProfiles.Remove(target.Model);
            this.characterBindings.RemoveAll(x => x.ProfileGuid               == profileGuid);
            this.config.CharacterProfileBindings.RemoveAll(x => x.ProfileGuid == profileGuid);

            if (wasActive)
            {
                this.activeProfile          = this.profiles.First(x => x.IsDefault);
                this.config.ActiveProfileId = this.activeProfile.Guid;
            }
        }

        this.config.QueueSave();
        this.NotifyDataChanged();

        if (wasActive)
            await this.ApplyAllWantStatesAsync("DeleteActiveProfile").ConfigureAwait(false);

        return true;
    }

    /// <summary>
    /// 切换到指定方案，仅对当前运行态与目标方案的差集执行加载/卸载。
    /// </summary>
    /// <param name="targetProfileGuid">目标方案 GUID。</param>
    /// <param name="reason">切换原因日志标识。</param>
    /// <returns>应用结果统计。</returns>
    public async Task<ApplyResult> SwitchProfileAsync(Guid targetProfileGuid, string reason = "SwitchProfile")
    {
        await this.applySemaphore.WaitAsync().ConfigureAwait(false);

        try
        {
            using (this.dataLock.EnterScope())
            {
                var target = this.profiles.FirstOrDefault(x => x.Guid == targetProfileGuid);
                if (target == null)
                    return new ApplyResult(0, 0, 0);

                this.activeProfile          = target;
                this.config.ActiveProfileId = target.Guid;
            }

            this.config.QueueSave();
            this.NotifyDataChanged();

            return await this.ApplyAllWantStatesCoreAsync(reason).ConfigureAwait(false);
        }
        finally
        {
            this.applySemaphore.Release();
        }
    }

    /// <summary>
    /// 获取指定角色绑定的方案 GUID；未绑定时返回 <see langword="null"/>。
    /// </summary>
    /// <param name="contentId">角色 ContentId。</param>
    /// <returns>绑定的方案 GUID，或 <see langword="null"/>。</returns>
    public Guid? GetBoundProfileGuid(ulong contentId)
    {
        if (contentId == 0)
            return null;

        using (this.dataLock.EnterScope())
        {
            var binding = this.characterBindings.FirstOrDefault(x => x.ContentId == contentId);
            return binding?.ProfileGuid;
        }
    }

    /// <summary>
    /// 将指定角色 1 对 1 绑定到目标方案。
    /// </summary>
    /// <param name="contentId">角色 ContentId。</param>
    /// <param name="displayName">角色显示名。</param>
    /// <param name="serverName">服务器名。</param>
    /// <param name="profileGuid">目标方案 GUID。</param>
    /// <returns>是否成功。</returns>
    public bool BindCharacterToProfile(ulong contentId, string displayName, string serverName, Guid profileGuid)
    {
        if (contentId == 0)
            return false;

        using (this.dataLock.EnterScope())
        {
            if (this.profiles.All(x => x.Guid != profileGuid))
                return false;

            var existing = this.characterBindings.FirstOrDefault(x => x.ContentId == contentId);

            if (existing != null)
            {
                existing.ProfileGuid = profileGuid;
                if (!string.IsNullOrWhiteSpace(displayName))
                    existing.DisplayName = displayName;
                if (!string.IsNullOrWhiteSpace(serverName))
                    existing.ServerName = serverName;
            }
            else
            {
                var model = new CharacterProfileBindingModel
                {
                    ContentId   = contentId,
                    DisplayName = displayName,
                    ServerName  = serverName,
                    ProfileGuid = profileGuid
                };
                this.characterBindings.Add(model);
                this.config.CharacterProfileBindings.Add(model);
            }
        }

        this.config.QueueSave();
        this.NotifyDataChanged();
        return true;
    }

    /// <summary>
    /// 解除指定角色的方案绑定。
    /// </summary>
    /// <param name="contentId">角色 ContentId。</param>
    /// <returns>是否解除了绑定。</returns>
    public bool UnbindCharacter(ulong contentId)
    {
        bool removed;

        using (this.dataLock.EnterScope())
        {
            removed = this.characterBindings.RemoveAll(x => x.ContentId == contentId) > 0;
            this.config.CharacterProfileBindings.RemoveAll(x => x.ContentId == contentId);
        }

        if (removed)
        {
            this.config.QueueSave();
            this.NotifyDataChanged();
        }

        return removed;
    }

    /// <summary>
    /// 登录指定角色时自动切换到该角色绑定的方案；若角色未绑定且存在其他角色绑定，则切回默认方案。
    /// </summary>
    /// <param name="characterContentId">角色 ContentId。</param>
    /// <param name="reason">切换原因。</param>
    /// <returns>异步任务。</returns>
    public async Task SwitchToCharacterProfileAsync(ulong characterContentId, string reason = "Login start")
    {
        if (characterContentId == 0 || !this.HasAnyCharacterBindings)
            return;

        var targetGuid = this.GetBoundProfileGuid(characterContentId) ?? DefaultProfileGUID;
        if (targetGuid == this.ActiveProfileGuid)
            return;

        await this.SwitchProfileAsync(targetGuid, reason).ConfigureAwait(false);
    }

    /// <summary>
    /// 创建新的自定义文件夹。
    /// </summary>
    /// <param name="name">文件夹名称。</param>
    /// <param name="entries">可选初始插件条目。</param>
    /// <returns>新建的文件夹实例。</returns>
    public PluginFolder CreateFolder(string? name = null, IEnumerable<PluginFolderEntryModel>? entries = null)
    {
        PluginFolder created;

        using (this.dataLock.EnterScope())
        {
            var baseName = name.IsNullOrWhitespace() ?
                               "新文件夹" :
                               name.Trim();
            var model = new PluginFolderModel
            {
                Guid = Guid.NewGuid(),
                Name = this.GenerateUniqueFolderNameLocked(baseName)
            };

            if (entries != null)
            {
                var seenIds   = new HashSet<Guid>();
                var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (var entry in entries)
                {
                    if (entry.WorkingPluginId != Guid.Empty && !seenIds.Add(entry.WorkingPluginId))
                        continue;

                    if (entry.WorkingPluginId == Guid.Empty            &&
                        !string.IsNullOrWhiteSpace(entry.InternalName) &&
                        !seenNames.Add(entry.InternalName))
                        continue;

                    model.Plugins.Add
                    (
                        new PluginFolderEntryModel
                        {
                            WorkingPluginId = entry.WorkingPluginId,
                            InternalName    = entry.InternalName,
                            RepoUrl         = entry.RepoUrl
                        }
                    );
                }
            }

            this.config.PluginFolders.Add(model);
            created = new PluginFolder(this, model);
            this.folders.Add(created);
        }

        this.config.QueueSave();
        this.NotifyDataChanged();
        return created;
    }

    /// <summary>
    /// 重命名自定义文件夹。
    /// </summary>
    /// <param name="folderGuid">文件夹 GUID。</param>
    /// <param name="newName">新名称。</param>
    /// <returns>是否成功。</returns>
    public bool RenameFolder(Guid folderGuid, string newName)
    {
        var trimmed = newName.Trim();
        if (trimmed.Length == 0)
            return false;

        var folder = this.FindFolder(folderGuid);
        if (folder == null)
            return false;

        folder.Name = trimmed;
        return true;
    }

    /// <summary>
    /// 删除自定义文件夹（不影响任何插件运行状态或方案）。
    /// </summary>
    /// <param name="folderGuid">文件夹 GUID。</param>
    /// <returns>是否删除成功。</returns>
    public bool DeleteFolder(Guid folderGuid)
    {
        var removed = false;

        using (this.dataLock.EnterScope())
        {
            var target = this.folders.FirstOrDefault(x => x.Guid == folderGuid);

            if (target != null)
            {
                this.folders.Remove(target);
                this.config.PluginFolders.Remove(target.Model);
                removed = true;
            }
        }

        if (removed)
        {
            this.config.QueueSave();
            this.NotifyDataChanged();
        }

        return removed;
    }

    /// <summary>
    /// 从 DP2 或旧版 DP1 分享码导入并创建一个新文件夹。
    /// </summary>
    /// <param name="shareCode">分享码字符串。</param>
    /// <returns>导入生成的文件夹；分享码无效时返回 <see langword="null"/>。</returns>
    public PluginFolder? ImportFolderFromShareCode(string? shareCode)
    {
        var bundle = PluginShareBundle.Deserialize(shareCode);
        if (bundle == null)
            return null;

        var pm = Service<PluginManager>.GetNullable();
        var (installedById, installedByInternalName) = BuildInstalledLookups(pm?.InstalledPlugins ?? []);

        var entries = new List<PluginFolderEntryModel>(bundle.Plugins.Count);

        foreach (var item in bundle.Plugins)
        {
            var     resolved = ResolveInstalledPlugin(Guid.Empty, item.InternalName, installedById, installedByInternalName);
            string? repoUrl  = null;
            if (!string.IsNullOrWhiteSpace(item.RepoUrl))
                repoUrl = item.RepoUrl;
            else if (resolved is { IsDev: false })
                repoUrl = resolved.Manifest.InstalledFromUrl;

            entries.Add
            (
                new PluginFolderEntryModel
                {
                    WorkingPluginId = resolved?.EffectiveWorkingPluginId ?? Guid.Empty,
                    InternalName    = resolved?.Manifest.InternalName    ?? item.InternalName,
                    RepoUrl         = repoUrl
                }
            );
        }

        return this.CreateFolder(bundle.Name, entries);
    }

    /// <summary>
    /// 批量设置文件夹内所有已安装插件在当前方案中的启用状态并立即应用。
    /// </summary>
    /// <param name="folder">目标文件夹。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <param name="reason">操作原因。</param>
    /// <returns>应用结果统计。</returns>
    public async Task<ApplyResult> SetFolderPluginsEnabledAsync(PluginFolder folder, bool enabled, string reason = "FolderBatch")
    {
        await this.applySemaphore.WaitAsync().ConfigureAwait(false);

        try
        {
            var installed = Service<PluginManager>.GetNullable()?.InstalledPlugins ?? [];
            var (installedById, installedByInternalName) = BuildInstalledLookups(installed);

            var targetIds  = new HashSet<Guid>();
            var active     = this.ActiveProfile;
            var anyChanged = false;

            foreach (var entry in folder.GetEntriesSnapshot())
            {
                var resolved = ResolveInstalledPlugin(entry.WorkingPluginId, entry.InternalName, installedById, installedByInternalName);
                if (resolved == null)
                    continue;

                var id = resolved.EffectiveWorkingPluginId;
                targetIds.Add(id);
                anyChanged |= active.SetPluginState(id, resolved.Manifest.InternalName, enabled);
            }

            if (anyChanged)
            {
                this.config.QueueSave();
                this.NotifyDataChanged();
            }

            if (targetIds.Count == 0)
                return new ApplyResult(0, 0, 0);

            return await this.ApplyAllWantStatesCoreAsync(reason, targetIds).ConfigureAwait(false);
        }
        finally
        {
            this.applySemaphore.Release();
        }
    }

    /// <summary>
    /// 将当前生效方案的期望状态应用到所有已安装插件。
    /// </summary>
    /// <param name="reason">应用原因。</param>
    /// <returns>异步任务。</returns>
    public async Task ApplyAllWantStatesAsync(string reason)
    {
        await this.applySemaphore.WaitAsync().ConfigureAwait(false);

        try
        {
            await this.ApplyAllWantStatesCoreAsync(reason).ConfigureAwait(false);
        }
        finally
        {
            this.applySemaphore.Release();
        }
    }

    /// <summary>
    /// 将所有方案与文件夹中空 GUID 的条目按内部名迁移为真实工作 ID。
    /// </summary>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="newGuid">插件工作 ID。</param>
    public void MigrateProfilesToGuidsForPlugin(string internalName, Guid newGuid)
    {
        if (internalName.IsNullOrEmpty() || newGuid == Guid.Empty)
            return;

        var profileMigrated = false;
        foreach (var profile in this.Profiles)
            profileMigrated |= profile.MigrateEmptyGuid(internalName, newGuid);

        if (profileMigrated)
        {
            this.config.QueueSave();
            this.NotifyDataChanged();
        }

        foreach (var folder in this.Folders)
            folder.MigrateEmptyGuid(internalName, newGuid);
    }

    /// <summary>
    /// 校验方案与文件夹中是否存在重复工作 ID。
    /// </summary>
    public void ParanoiaValidateProfiles()
    {
        foreach (var profile in this.Profiles)
        {
            var seen = new HashSet<Guid>();

            foreach (var entry in profile.GetEntriesSnapshot())
            {
                if (entry.WorkingPluginId != Guid.Empty && !seen.Add(entry.WorkingPluginId))
                    throw new Exception($"Plugin '{entry.WorkingPluginId}'('{entry.InternalName}') is duplicated in profile '{profile.Guid}'('{profile.Name}')");
            }
        }
    }

    /// <summary>
    /// 查找指定 GUID 的方案。
    /// </summary>
    /// <param name="profileGuid">方案 GUID。</param>
    /// <returns>匹配的方案；未找到时返回 <see langword="null"/>。</returns>
    public PluginProfile? FindProfile(Guid profileGuid)
    {
        using (this.dataLock.EnterScope())
            return this.profiles.FirstOrDefault(x => x.Guid == profileGuid);
    }

    /// <summary>
    /// 查找指定 GUID 的文件夹。
    /// </summary>
    /// <param name="folderGuid">文件夹 GUID。</param>
    /// <returns>匹配的文件夹；未找到时返回 <see langword="null"/>。</returns>
    public PluginFolder? FindFolder(Guid folderGuid)
    {
        using (this.dataLock.EnterScope())
            return this.folders.FirstOrDefault(x => x.Guid == folderGuid);
    }

    [GeneratedRegex(@" \(.* Mix\)")]
    private static partial Regex MixRegex();

    private async Task<ApplyResult> ApplyAllWantStatesCoreAsync(string reason, HashSet<Guid>? targetPluginIds = null)
    {
        var succeeded = 0;
        var skipped   = 0;
        var failed    = 0;

        try
        {
            var wantedPluginIds = this.ActiveProfile.GetEnabledPluginIds();
            Log.Information
            (
                "Applying want states... (reason={Reason}, profile={Profile}, wantedCount={Count}, scoped={Scoped})",
                reason,
                this.ActiveProfile.Name,
                wantedPluginIds.Count,
                targetPluginIds != null
            );

            var pending = new List<(LocalPlugin Plugin, bool WantThis, Task<bool> ApplyTask)>();
            var batchId = Guid.NewGuid();
            var pm      = Service<PluginManager>.Get();

            foreach (var installedPlugin in pm.InstalledPlugins)
            {
                var pluginId = installedPlugin.EffectiveWorkingPluginId;
                if (targetPluginIds != null && !targetPluginIds.Contains(pluginId))
                    continue;

                var wantThis = wantedPluginIds.Contains(pluginId);

                switch (wantThis, installedPlugin.IsLoaded)
                {
                    case (true, false):
                        if (!installedPlugin.ApplicableForAutomaticLoads)
                        {
                            Log.Warning("\t=> {Name} wanted active, but not applicable", installedPlugin.Manifest.InternalName);
                            skipped++;
                            continue;
                        }

                        break;
                    case (false, true):
                        break;
                    default:
                        continue;
                }

                var applyTask = pm.ApplyPluginRunningStateAsync(installedPlugin, wantThis, PluginLoadReason.Installer, batchId: batchId);

                if (applyTask.IsCompletedSuccessfully && !applyTask.Result)
                {
                    var kind = wantThis ?
                                   PluginOperationKind.Enable :
                                   PluginOperationKind.Disable;
                    Log.Information("\t=> Skipping {Kind} for {Name} because another operation is in progress", kind, installedPlugin.Manifest.InternalName);
                    skipped++;
                    continue;
                }

                Log.Information
                (
                    "\t=> {Action} {Name}",
                    wantThis ?
                        "Enabling" :
                        "Disabling",
                    installedPlugin.Manifest.InternalName
                );
                pending.Add((installedPlugin, wantThis, applyTask));
            }

            foreach (var (installedPlugin, wantThis, applyTask) in pending)
            {
                try
                {
                    var ran = await applyTask.ConfigureAwait(false);

                    if (!ran)
                    {
                        skipped++;
                        continue;
                    }

                    var matchedTarget = wantThis ?
                                            installedPlugin.IsLoaded :
                                            !installedPlugin.IsLoaded;
                    if (matchedTarget)
                        succeeded++;
                    else
                        failed++;
                }
                catch (Exception ex)
                {
                    failed++;
                    Log.Error(ex, "Couldn't apply state for plugin {Name}", installedPlugin.Manifest.InternalName);
                }
            }

            Log.Information("Applied! (reason={Reason}, succeeded={Succeeded}, skipped={Skipped}, failed={Failed})", reason, succeeded, skipped, failed);
            return new ApplyResult(succeeded, skipped, failed);
        }
        finally
        {
            this.NotifyDataChanged();
        }
    }

    private string GenerateUniqueProfileNameLocked(string startingWith)
    {
        if (this.profiles.All(x => !string.Equals(x.Name, startingWith, StringComparison.OrdinalIgnoreCase)))
            return startingWith;

        startingWith = MixRegex().Replace(startingWith, string.Empty);

        while (true)
        {
            var candidate = $"{startingWith} ({CultureInfo.InvariantCulture.TextInfo.ToTitleCase(Util.GetRandomName())} Mix)";
            if (this.profiles.All(x => !string.Equals(x.Name, candidate, StringComparison.OrdinalIgnoreCase)))
                return candidate;
        }
    }

    private string GenerateUniqueFolderNameLocked(string startingWith)
    {
        if (this.folders.All(x => !string.Equals(x.Name, startingWith, StringComparison.OrdinalIgnoreCase)))
            return startingWith;

        var index = 2;

        while (true)
        {
            var candidate = $"{startingWith} ({index})";
            if (this.folders.All(x => !string.Equals(x.Name, candidate, StringComparison.OrdinalIgnoreCase)))
                return candidate;

            index++;
        }
    }

    private Dictionary<Guid, ProfilePluginSummary> GetOrRebuildSummaryCache()
    {
        var currentGeneration = Volatile.Read(ref this.summaryGeneration);
        var current           = Volatile.Read(ref this.summarySnapshot);
        if (current.Generation == currentGeneration)
            return current.Data;

        using (this.summaryLock.EnterScope())
        {
            currentGeneration = Volatile.Read(ref this.summaryGeneration);
            current           = Volatile.Read(ref this.summarySnapshot);
            if (current.Generation == currentGeneration)
                return current.Data;

            var                                    pm                      = Service<PluginManager>.GetNullable();
            Dictionary<Guid, LocalPlugin>?         installedById           = null;
            Dictionary<string, List<LocalPlugin>>? installedByInternalName = null;
            if (pm != null)
                (installedById, installedByInternalName) = BuildInstalledLookups(pm.InstalledPlugins);

            var wantedIds       = this.ActiveProfile.GetEnabledPluginIds();
            var foldersSnapshot = this.Folders;
            var membersByPlugin = new Dictionary<Guid, List<Guid>>();

            foreach (var folder in foldersSnapshot)
            {
                var folderGuid = folder.Guid;

                foreach (var entry in folder.GetEntriesSnapshot())
                {
                    var targetId = installedById != null && installedByInternalName != null ?
                                       ResolveInstalledPlugin
                                           (entry.WorkingPluginId, entry.InternalName, installedById, installedByInternalName)?.EffectiveWorkingPluginId ??
                                       entry.WorkingPluginId :
                                       entry.WorkingPluginId;

                    if (targetId == Guid.Empty)
                        continue;

                    if (!membersByPlugin.TryGetValue(targetId, out var members))
                    {
                        members                   = [];
                        membersByPlugin[targetId] = members;
                    }

                    if (!members.Contains(folderGuid))
                        members.Add(folderGuid);
                }
            }

            var newCache = new Dictionary<Guid, ProfilePluginSummary>(wantedIds.Count + membersByPlugin.Count);

            foreach (var id in wantedIds)
            {
                if (membersByPlugin.TryGetValue(id, out var members))
                    newCache[id] = new ProfilePluginSummary(true, members.Count, [.. members]);
                else
                    newCache[id] = new ProfilePluginSummary(true, 0, []);
            }

            foreach (var (id, members) in membersByPlugin)
            {
                if (!newCache.ContainsKey(id))
                    newCache[id] = new ProfilePluginSummary(false, members.Count, [.. members]);
            }

            var nextSnapshot = new SummarySnapshot(currentGeneration, newCache);
            Volatile.Write(ref this.summarySnapshot, nextSnapshot);
            return newCache;
        }
    }

    private PluginProfile LoadFromConfigInitially()
    {
        var changed = false;

        this.config.PluginProfiles           ??= [];
        this.config.PluginFolders            ??= [];
        this.config.CharacterProfileBindings ??= [];

        // 一次性迁移旧版 DefaultProfile / SavedProfiles 数据
        if (this.config.PluginProfiles.Count == 0 && (this.config.DefaultProfile != null || this.config.SavedProfiles is { Count: > 0 }))
        {
            this.MigrateLegacyCollectionsLocked();
            changed = true;
        }

        var defaultModel = this.config.PluginProfiles.FirstOrDefault(x => x.Guid == DefaultProfileGUID);

        if (defaultModel == null)
        {
            defaultModel = new PluginProfileModel
            {
                Guid = DefaultProfileGUID,
                Name = PluginProfile.DEFAULT_NAME
            };
            this.config.PluginProfiles.Insert(0, defaultModel);
            changed = true;
        }
        else if (defaultModel.Name != PluginProfile.DEFAULT_NAME)
        {
            defaultModel.Name = PluginProfile.DEFAULT_NAME;
            changed           = true;
        }

        foreach (var model in this.config.PluginProfiles)
            this.profiles.Add(new PluginProfile(this, model));

        foreach (var model in this.config.PluginFolders)
            this.folders.Add(new PluginFolder(this, model));

        var validProfileGuids = this.profiles.Select(x => x.Guid).ToHashSet();
        var seenCharacters    = new HashSet<ulong>();

        foreach (var binding in this.config.CharacterProfileBindings.ToArray())
        {
            if (binding.ContentId == 0 || !validProfileGuids.Contains(binding.ProfileGuid) || !seenCharacters.Add(binding.ContentId))
            {
                this.config.CharacterProfileBindings.Remove(binding);
                changed = true;
                continue;
            }

            this.characterBindings.Add(binding);
        }

        var active = this.profiles.FirstOrDefault(x => x.Guid == this.config.ActiveProfileId) ??
                     this.profiles.First(x => x.IsDefault);

        if (this.config.ActiveProfileId != active.Guid)
        {
            this.config.ActiveProfileId = active.Guid;
            changed                     = true;
        }

        if (changed)
            this.config.QueueSave();

        Interlocked.Increment(ref this.summaryGeneration);
        return active;
    }

    private void MigrateLegacyCollectionsLocked()
    {
        var defaultModel = new PluginProfileModel
        {
            Guid = DefaultProfileGUID,
            Name = PluginProfile.DEFAULT_NAME
        };

        var seenDefaultIds = new HashSet<Guid>();

        if (this.config.DefaultProfile is ProfileModelV1 legacyDefault)
        {
            foreach (var entry in legacyDefault.Plugins)
            {
                if (entry.WorkingPluginId == Guid.Empty || !seenDefaultIds.Add(entry.WorkingPluginId))
                    continue;

                defaultModel.Plugins.Add
                (
                    new PluginProfileEntryModel
                    {
                        WorkingPluginID = entry.WorkingPluginId,
                        InternalName    = entry.InternalName,
                        IsEnabled       = entry.IsEnabled
                    }
                );
            }
        }

        this.config.PluginProfiles.Add(defaultModel);

        if (this.config.SavedProfiles != null)
        {
            foreach (var saved in this.config.SavedProfiles)
            {
                if (saved is not ProfileModelV1 modelV1)
                    continue;

                var name = string.IsNullOrWhiteSpace(modelV1.Name) ?
                               "迁移的合集" :
                               modelV1.Name.Trim();

                if (modelV1.EnableForCharacters && modelV1.EnabledCharacters is { Count: > 0 })
                {
                    var migratedProfile = new PluginProfileModel
                    {
                        Guid = modelV1.Guid == Guid.Empty || modelV1.Guid == DefaultProfileGUID ?
                                   Guid.NewGuid() :
                                   modelV1.Guid,
                        Name = name
                    };

                    var byId = new Dictionary<Guid, PluginProfileEntryModel>();

                    foreach (var baseEntry in defaultModel.Plugins)
                    {
                        var copy = new PluginProfileEntryModel
                        {
                            WorkingPluginID = baseEntry.WorkingPluginID,
                            InternalName    = baseEntry.InternalName,
                            IsEnabled       = baseEntry.IsEnabled
                        };
                        migratedProfile.Plugins.Add(copy);
                        byId[copy.WorkingPluginID] = copy;
                    }

                    foreach (var entry in modelV1.Plugins)
                    {
                        if (entry.WorkingPluginId == Guid.Empty)
                            continue;

                        if (byId.TryGetValue(entry.WorkingPluginId, out var existing))
                            existing.IsEnabled = entry.IsEnabled;
                        else
                        {
                            var added = new PluginProfileEntryModel
                            {
                                WorkingPluginID = entry.WorkingPluginId,
                                InternalName    = entry.InternalName,
                                IsEnabled       = entry.IsEnabled
                            };
                            migratedProfile.Plugins.Add(added);
                            byId[added.WorkingPluginID] = added;
                        }
                    }

                    this.config.PluginProfiles.Add(migratedProfile);

                    foreach (var ch in modelV1.EnabledCharacters)
                    {
                        if (ch.ContentId == 0)
                            continue;

                        this.config.CharacterProfileBindings.Add
                        (
                            new CharacterProfileBindingModel
                            {
                                ContentId   = ch.ContentId,
                                DisplayName = ch.DisplayName,
                                ServerName  = ch.ServerName,
                                ProfileGuid = migratedProfile.Guid
                            }
                        );
                    }
                }
                else
                {
                    var migratedFolder = new PluginFolderModel
                    {
                        Guid = modelV1.Guid == Guid.Empty ?
                                   Guid.NewGuid() :
                                   modelV1.Guid,
                        Name = name
                    };

                    foreach (var entry in modelV1.Plugins)
                    {
                        if (entry.WorkingPluginId == Guid.Empty && string.IsNullOrWhiteSpace(entry.InternalName))
                            continue;

                        migratedFolder.Plugins.Add
                        (
                            new PluginFolderEntryModel
                            {
                                WorkingPluginId = entry.WorkingPluginId,
                                InternalName    = entry.InternalName ?? string.Empty
                            }
                        );
                    }

                    this.config.PluginFolders.Add(migratedFolder);
                }
            }
        }

        this.config.DefaultProfile = null;
        this.config.SavedProfiles  = null;
        Log.Information
        (
            "Migrated legacy collections: {Profiles} profile(s), {Folders} folder(s), {Bindings} character binding(s)",
            this.config.PluginProfiles.Count,
            this.config.PluginFolders.Count,
            this.config.CharacterProfileBindings.Count
        );
    }

    /// <summary>
    /// 批量应用或切换方案的执行结果摘要。
    /// </summary>
    /// <param name="Succeeded">成功变更运行状态的插件数。</param>
    /// <param name="Skipped">因繁忙或不符合自动加载条件而跳过的插件数。</param>
    /// <param name="Failed">变更运行状态失败的插件数。</param>
    internal readonly record struct ApplyResult
    (
        int Succeeded,
        int Skipped,
        int Failed
    );

    /// <summary>
    /// 角色与方案绑定的只读快照。
    /// </summary>
    /// <param name="ContentId">角色 ContentId。</param>
    /// <param name="DisplayName">角色显示名。</param>
    /// <param name="ServerName">服务器名称。</param>
    /// <param name="ProfileGuid">绑定的方案 GUID。</param>
    internal readonly record struct CharacterBinding
    (
        ulong  ContentId,
        string DisplayName,
        string ServerName,
        Guid   ProfileGuid
    );

    private sealed record SummarySnapshot
    (
        long                                   Generation,
        Dictionary<Guid, ProfilePluginSummary> Data
    );

    #region 常量

    /// <summary>
    /// 内置默认方案的固定哨兵 GUID。
    /// </summary>
    public static readonly Guid DefaultProfileGUID = new("00000000-0000-0000-0000-000000000001");

    #endregion
}
