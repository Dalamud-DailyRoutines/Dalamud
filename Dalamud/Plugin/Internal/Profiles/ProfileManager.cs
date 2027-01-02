using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Player;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Profiles.Models;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;
using Dalamud.Utility.Internal;
using FFXIVClientStructs.FFXIV.Client.UI.Agent;
using PluginFolderData = Dalamud.Plugin.Internal.Profiles.Models.PluginFolder;
using PluginProfileData = Dalamud.Plugin.Internal.Profiles.Models.PluginProfile;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 负责管理插件方案（单选套装）、角色 1 对 1 方案绑定以及自定义插件文件夹。
/// </summary>
[ServiceManager.BlockingEarlyLoadedService($"Data provider for {nameof(PluginManager)}.")]
internal sealed class ProfileManager : IServiceType
{
    private static readonly ModuleLog            Log          = ModuleLog.Create<ProfileManager>();
    private static readonly ProfilePluginSummary EmptySummary = new(false, 0, []);

    private readonly DalamudConfiguration          config;
    private readonly List<PluginProfile>           profiles          = [];
    private readonly List<PluginFolder>            folders           = [];
    private readonly List<CharacterProfileBinding> characterBindings = [];
    private readonly Lock                          dataLock          = new();
    private readonly Lock                          summaryLock       = new();
    private readonly SemaphoreSlim                 applySemaphore    = new(1, 1);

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
    public Guid ActiveProfileGUID => this.ActiveProfile.GUID;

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
                return [.. this.characterBindings.Select(x => new CharacterBinding(x.ContentID, x.DisplayName, x.ServerName, x.ProfileGUID))];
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
    /// 获取当前已登录角色或大厅选中角色的 Content ID。
    /// </summary>
    /// <returns>角色 Content ID；不可用时返回 <see langword="null"/>。</returns>
    public static unsafe ulong? FindApplicableContentIDFromGameState()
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
    public static (Dictionary<Guid, LocalPlugin> ByID, Dictionary<string, List<LocalPlugin>> ByInternalName) BuildInstalledLookups
    (
        IEnumerable<LocalPlugin> installed
    )
    {
        var byID           = new Dictionary<Guid, LocalPlugin>();
        var byInternalName = new Dictionary<string, List<LocalPlugin>>(StringComparer.OrdinalIgnoreCase);

        foreach (var plugin in installed)
        {
            var id = plugin.EffectiveWorkingPluginId;
            if (id != Guid.Empty)
                byID.TryAdd(id, plugin);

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

        return (byID, byInternalName);
    }

    /// <summary>
    /// 将工作 ID 与内部名解析为已安装插件（优先匹配 ID，缺失时按内部名回退匹配）。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="installedByID">按 ID 索引的查找表。</param>
    /// <param name="installedByInternalName">按内部名索引的查找表。</param>
    /// <returns>匹配的已安装插件；未找到时返回 <see langword="null"/>。</returns>
    public static LocalPlugin? ResolveInstalledPlugin
    (
        Guid                                           workingPluginID,
        string?                                        internalName,
        IReadOnlyDictionary<Guid, LocalPlugin>         installedByID,
        IReadOnlyDictionary<string, List<LocalPlugin>> installedByInternalName
    )
    {
        if (workingPluginID != Guid.Empty && installedByID.TryGetValue(workingPluginID, out var exact))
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
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <returns>是否期望启用。</returns>
    public bool GetWantStateFast(Guid workingPluginID) =>
        this.GetOrRebuildSummaryCache().TryGetValue(workingPluginID, out var summary) && summary.IsWanted;

    /// <summary>
    /// 获取某插件的缓存摘要（当前方案期望状态及所属文件夹）。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <returns>插件摘要。</returns>
    public ProfilePluginSummary GetPluginProfileSummary(Guid workingPluginID) =>
        this.GetOrRebuildSummaryCache().GetValueOrDefault(workingPluginID, EmptySummary);

    /// <summary>
    /// 判断某插件是否属于任意自定义文件夹。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <returns>是否在任意自定义文件夹中。</returns>
    public bool IsInAnyCustomFolder(Guid workingPluginID) =>
        this.GetPluginProfileSummary(workingPluginID).FolderCount > 0;

    /// <summary>
    /// 尝试读取某插件在当前生效方案中已记录的启用状态。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <returns>已记录状态；未记录时返回 <see langword="null"/>。</returns>
    public bool? TryGetPluginEnabledState(Guid workingPluginID) =>
        this.ActiveProfile.TryGetPluginEnabledState(workingPluginID);

    /// <summary>
    /// 获取所有方案中记录过状态的插件工作 ID 集合。
    /// </summary>
    /// <returns>插件工作 ID 列表。</returns>
    public IReadOnlyList<Guid> GetStoredPluginStateIDs()
    {
        var ids = new HashSet<Guid>();

        foreach (var profile in this.Profiles)
        {
            foreach (var id in profile.GetStoredPluginIDs())
                ids.Add(id);
        }

        return [.. ids];
    }

    /// <summary>
    /// 读取某插件在当前生效方案中的期望状态，若尚未记录则写入初始状态。
    /// </summary>
    /// <remarks>
    /// 切换方案时，方案中没有记录的插件视为禁用。其他方案已记录过的插件在此沿用同一规则，
    /// 否则同一方案在切换后与重启后会得到不同结果。只有所有方案都未记录的新插件才使用默认状态。
    /// </remarks>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="defaultState">未记录时的默认状态。</param>
    /// <param name="addIfNotDeclared">是否自动持久化默认状态。</param>
    /// <returns>是否期望启用。</returns>
    public Task<bool> GetWantStateAsync(Guid workingPluginID, string? internalName, bool defaultState, bool addIfNotDeclared = true)
    {
        var active = this.ActiveProfile;
        var stored = active.TryGetPluginEnabledState(workingPluginID);
        if (stored.HasValue)
            return Task.FromResult(stored.Value);

        if (addIfNotDeclared && workingPluginID != Guid.Empty)
        {
            var knownElsewhere = this.Profiles.Any(x => x.TryGetPluginEnabledState(workingPluginID).HasValue);
            var initialState   = !knownElsewhere && defaultState;

            if (active.SetPluginState(workingPluginID, internalName, initialState))
            {
                Log.Verbose
                    ("{Guid}({InternalName}) was not in active profile {Profile}, adding with {State}", workingPluginID, internalName, active, initialState);
                this.config.QueueSave();
                this.NotifyDataChanged();
            }

            return Task.FromResult(initialState);
        }

        return Task.FromResult(false);
    }

    /// <summary>
    /// 在当前生效方案中设置某插件的启用状态，并可选立即应用运行态。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <param name="apply">是否立即加载/卸载插件。</param>
    /// <returns>异步任务。</returns>
    public async Task SetPluginEnabledStateAsync(Guid workingPluginID, string? internalName, bool enabled, bool apply = false)
    {
        if (workingPluginID == Guid.Empty)
            return;

        var changed = this.ActiveProfile.SetPluginState(workingPluginID, internalName, enabled);

        if (changed)
        {
            this.config.QueueSave();
            this.NotifyDataChanged();
        }

        if (apply)
        {
            var pm              = Service<PluginManager>.Get();
            var installedPlugin = pm.InstalledPlugins.FirstOrDefault(x => x.EffectiveWorkingPluginId == workingPluginID);
            if (installedPlugin != null)
                await pm.ApplyPluginRunningStateAsync(installedPlugin, enabled, PluginLoadReason.Installer).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// 将某插件在所有方案中统一设为启用或禁用，并应用到当前运行态。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <returns>异步任务。</returns>
    public async Task SetPluginEnabledInAllProfilesAsync(Guid workingPluginID, string? internalName, bool enabled)
    {
        if (workingPluginID == Guid.Empty)
            return;

        var anyChanged = false;
        foreach (var profile in this.Profiles)
            anyChanged |= profile.SetPluginState(workingPluginID, internalName, enabled);

        if (anyChanged)
        {
            this.config.QueueSave();
            this.NotifyDataChanged();
        }

        var pm              = Service<PluginManager>.Get();
        var installedPlugin = pm.InstalledPlugins.FirstOrDefault(x => x.EffectiveWorkingPluginId == workingPluginID);
        if (installedPlugin != null)
            await pm.ApplyPluginRunningStateAsync(installedPlugin, enabled, PluginLoadReason.Installer).ConfigureAwait(false);
    }

    /// <summary>
    /// 从所有方案中移除已卸载插件的状态记录。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    public void RemovePluginEnabledState(Guid workingPluginID)
    {
        var anyRemoved = false;
        foreach (var profile in this.Profiles)
            anyRemoved |= profile.RemovePluginState(workingPluginID);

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
            var model = new PluginProfileData
            {
                GUID = Guid.NewGuid(),
                Name = GenerateUniqueName(baseName, this.profiles.Select(x => x.Name))
            };

            if (copyFrom != null)
            {
                foreach (var entry in copyFrom.GetEntriesSnapshot())
                {
                    model.Plugins.Add
                    (
                        new PluginProfileEntry
                        {
                            WorkingPluginID = entry.WorkingPluginID,
                            InternalName    = entry.InternalName,
                            IsEnabled       = entry.IsEnabled
                        }
                    );
                }
            }

            this.config.PluginProfiles.Add(model);
            created = new PluginProfile(model);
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
        var enabledIDs = enabledPlugins.Select(p => p.EffectiveWorkingPluginId).Where(id => id != Guid.Empty).ToHashSet();
        var installed  = Service<PluginManager>.GetNullable()?.InstalledPlugins ?? [];

        PluginProfile created;

        using (this.dataLock.EnterScope())
        {
            var baseName = name.IsNullOrWhitespace() ?
                               "新方案" :
                               name.Trim();
            var model = new PluginProfileData
            {
                GUID = Guid.NewGuid(),
                Name = GenerateUniqueName(baseName, this.profiles.Select(x => x.Name))
            };

            foreach (var plugin in installed)
            {
                var id = plugin.EffectiveWorkingPluginId;
                if (id == Guid.Empty)
                    continue;

                model.Plugins.Add
                (
                    new PluginProfileEntry
                    {
                        WorkingPluginID = id,
                        InternalName    = plugin.Manifest.InternalName,
                        IsEnabled       = enabledIDs.Contains(id)
                    }
                );
            }

            this.config.PluginProfiles.Add(model);
            created = new PluginProfile(model);
            this.profiles.Add(created);
        }

        this.config.QueueSave();
        this.NotifyDataChanged();
        return created;
    }

    /// <summary>
    /// 重命名自定义方案。
    /// </summary>
    /// <param name="profileGUID">方案 GUID。</param>
    /// <param name="newName">新名称。</param>
    /// <returns>重命名结果。</returns>
    public RenameResult RenameProfile(Guid profileGUID, string newName)
    {
        var trimmed = newName.Trim();
        if (trimmed.Length == 0 || profileGUID == DefaultProfileGUID)
            return RenameResult.Invalid;

        using (this.dataLock.EnterScope())
        {
            var profile = this.profiles.FirstOrDefault(x => x.GUID == profileGUID);
            if (profile == null)
                return RenameResult.Invalid;

            if (this.profiles.Any(x => x.GUID != profileGUID && IsSameName(x.Name, trimmed)))
                return RenameResult.NameInUse;

            profile.SetName(trimmed);
        }

        this.config.QueueSave();
        this.NotifyDataChanged();
        return RenameResult.Success;
    }

    /// <summary>
    /// 删除自定义方案；若正在使用该方案则自动切换回默认方案并应用差集。
    /// </summary>
    /// <param name="profileGUID">方案 GUID。</param>
    /// <returns>异步任务，返回是否删除成功。</returns>
    public async Task<bool> DeleteProfileAsync(Guid profileGUID)
    {
        if (profileGUID == DefaultProfileGUID)
            return false;

        bool wasActive;

        using (this.dataLock.EnterScope())
        {
            var target = this.profiles.FirstOrDefault(x => x.GUID == profileGUID);
            if (target == null)
                return false;

            wasActive = ReferenceEquals(this.activeProfile, target);
            this.profiles.Remove(target);
            this.config.PluginProfiles.Remove(target.Model);
            this.characterBindings.RemoveAll(x => x.ProfileGUID               == profileGUID);
            this.config.CharacterProfileBindings.RemoveAll(x => x.ProfileGUID == profileGUID);

            if (wasActive)
            {
                this.activeProfile            = this.profiles.First(x => x.IsDefault);
                this.config.ActiveProfileGUID = this.activeProfile.GUID;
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
    /// <param name="targetProfileGUID">目标方案 GUID。</param>
    /// <param name="reason">切换原因日志标识。</param>
    /// <returns>应用结果统计。</returns>
    public async Task<ApplyResult> SwitchProfileAsync(Guid targetProfileGUID, string reason = "SwitchProfile")
    {
        await this.applySemaphore.WaitAsync().ConfigureAwait(false);

        try
        {
            using (this.dataLock.EnterScope())
            {
                var target = this.profiles.FirstOrDefault(x => x.GUID == targetProfileGUID);
                if (target == null)
                    return new ApplyResult(0, 0, 0);

                this.activeProfile            = target;
                this.config.ActiveProfileGUID = target.GUID;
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
    /// <param name="contentID">角色 Content ID。</param>
    /// <returns>绑定的方案 GUID，或 <see langword="null"/>。</returns>
    public Guid? GetBoundProfileGUID(ulong contentID)
    {
        if (contentID == 0)
            return null;

        using (this.dataLock.EnterScope())
        {
            var binding = this.characterBindings.FirstOrDefault(x => x.ContentID == contentID);
            return binding?.ProfileGUID;
        }
    }

    /// <summary>
    /// 将指定角色一对一绑定到目标方案。
    /// </summary>
    /// <param name="contentID">角色 Content ID。</param>
    /// <param name="displayName">角色显示名。</param>
    /// <param name="serverName">服务器名。</param>
    /// <param name="profileGUID">目标方案 GUID。</param>
    /// <returns>是否成功。</returns>
    public bool BindCharacterToProfile(ulong contentID, string displayName, string serverName, Guid profileGUID)
    {
        if (contentID == 0)
            return false;

        using (this.dataLock.EnterScope())
        {
            if (this.profiles.All(x => x.GUID != profileGUID))
                return false;

            var existing = this.characterBindings.FirstOrDefault(x => x.ContentID == contentID);

            if (existing != null)
            {
                existing.ProfileGUID = profileGUID;
                if (!string.IsNullOrWhiteSpace(displayName))
                    existing.DisplayName = displayName;
                if (!string.IsNullOrWhiteSpace(serverName))
                    existing.ServerName = serverName;
            }
            else
            {
                var model = new CharacterProfileBinding
                {
                    ContentID   = contentID,
                    DisplayName = displayName,
                    ServerName  = serverName,
                    ProfileGUID = profileGUID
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
    /// <param name="contentID">角色 Content ID。</param>
    /// <returns>是否解除了绑定。</returns>
    public bool UnbindCharacter(ulong contentID)
    {
        bool removed;

        using (this.dataLock.EnterScope())
        {
            removed = this.characterBindings.RemoveAll(x => x.ContentID == contentID) > 0;
            this.config.CharacterProfileBindings.RemoveAll(x => x.ContentID == contentID);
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
    /// <param name="characterContentID">角色 Content ID。</param>
    /// <param name="reason">切换原因。</param>
    /// <returns>异步任务。</returns>
    public async Task SwitchToCharacterProfileAsync(ulong characterContentID, string reason = "Login start")
    {
        if (characterContentID == 0 || !this.HasAnyCharacterBindings)
            return;

        var targetGUID = this.GetBoundProfileGUID(characterContentID) ?? DefaultProfileGUID;
        if (targetGUID == this.ActiveProfileGUID)
            return;

        await this.SwitchProfileAsync(targetGUID, reason).ConfigureAwait(false);
    }

    /// <summary>
    /// 创建新的自定义文件夹。
    /// </summary>
    /// <param name="name">文件夹名称。</param>
    /// <param name="entries">可选初始插件条目。</param>
    /// <returns>新建的文件夹实例。</returns>
    public PluginFolder CreateFolder(string? name = null, IEnumerable<PluginFolderEntry>? entries = null)
    {
        PluginFolder created;

        using (this.dataLock.EnterScope())
        {
            var baseName = name.IsNullOrWhitespace() ?
                               "新文件夹" :
                               name.Trim();
            var model = new PluginFolderData
            {
                GUID = Guid.NewGuid(),
                Name = GenerateUniqueName(baseName, this.folders.Select(x => x.Name))
            };

            if (entries != null)
            {
                var seenIDs   = new HashSet<Guid>();
                var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (var entry in entries)
                {
                    if (entry.WorkingPluginID != Guid.Empty && !seenIDs.Add(entry.WorkingPluginID))
                        continue;

                    if (entry.WorkingPluginID == Guid.Empty            &&
                        !string.IsNullOrWhiteSpace(entry.InternalName) &&
                        !seenNames.Add(entry.InternalName))
                        continue;

                    model.Plugins.Add
                    (
                        new PluginFolderEntry
                        {
                            WorkingPluginID = entry.WorkingPluginID,
                            InternalName    = entry.InternalName,
                            RepoURL         = entry.RepoURL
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
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <param name="newName">新名称。</param>
    /// <returns>重命名结果。</returns>
    public RenameResult RenameFolder(Guid folderGUID, string newName)
    {
        var trimmed = newName.Trim();
        if (trimmed.Length == 0)
            return RenameResult.Invalid;

        using (this.dataLock.EnterScope())
        {
            var folder = this.folders.FirstOrDefault(x => x.GUID == folderGUID);
            if (folder == null)
                return RenameResult.Invalid;

            if (this.folders.Any(x => x.GUID != folderGUID && IsSameName(x.Name, trimmed)))
                return RenameResult.NameInUse;

            folder.SetName(trimmed);
        }

        this.config.QueueSave();
        this.NotifyDataChanged();
        return RenameResult.Success;
    }

    /// <summary>
    /// 删除自定义文件夹（不影响任何插件运行状态或方案）。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <returns>是否删除成功。</returns>
    public bool DeleteFolder(Guid folderGUID)
    {
        var removed = false;

        using (this.dataLock.EnterScope())
        {
            var target = this.folders.FirstOrDefault(x => x.GUID == folderGUID);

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
    /// 调整自定义文件夹在列表中的位置。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <param name="targetIndex">目标下标（会自动钳制到有效范围）。</param>
    /// <returns>是否实际发生了顺序变化。</returns>
    public bool MoveFolder(Guid folderGUID, int targetIndex)
    {
        using (this.dataLock.EnterScope())
        {
            var currentIndex = this.folders.FindIndex(x => x.GUID == folderGUID);
            if (currentIndex < 0)
                return false;

            var clampedIndex = Math.Clamp(targetIndex, 0, this.folders.Count - 1);
            if (clampedIndex == currentIndex)
                return false;

            var folder = this.folders[currentIndex];
            this.folders.RemoveAt(currentIndex);
            this.folders.Insert(clampedIndex, folder);

            var modelIndex = this.config.PluginFolders.FindIndex(x => x.GUID == folderGUID);

            if (modelIndex >= 0)
            {
                var model = this.config.PluginFolders[modelIndex];
                this.config.PluginFolders.RemoveAt(modelIndex);
                this.config.PluginFolders.Insert(Math.Clamp(clampedIndex, 0, this.config.PluginFolders.Count), model);
            }
        }

        this.config.QueueSave();
        this.NotifyDataChanged();
        return true;
    }

    /// <summary>
    /// 从 DP2 或旧版 DP1 分享码导入并创建一个新文件夹。
    /// </summary>
    /// <param name="shareCode">分享码字符串。</param>
    /// <param name="customName">自定义文件夹名称；为空时使用分享码中的名称。</param>
    /// <returns>导入生成的文件夹；分享码无效时返回 <see langword="null"/>。</returns>
    public PluginFolder? ImportFolderFromShareCode(string? shareCode, string? customName = null)
    {
        var bundle = PluginShareBundle.Deserialize(shareCode);
        if (bundle == null)
            return null;

        var pm = Service<PluginManager>.GetNullable();
        var (installedByID, installedByInternalName) = BuildInstalledLookups(pm?.InstalledPlugins ?? []);

        var entries = new List<PluginFolderEntry>(bundle.Plugins.Count);

        foreach (var item in bundle.Plugins)
        {
            var     resolved = ResolveInstalledPlugin(Guid.Empty, item.InternalName, installedByID, installedByInternalName);
            string? repoURL  = null;
            if (!string.IsNullOrWhiteSpace(item.RepoURL))
                repoURL = item.RepoURL;
            else if (resolved is { IsDev: false })
                repoURL = resolved.Manifest.InstalledFromUrl;

            entries.Add
            (
                new PluginFolderEntry
                {
                    WorkingPluginID = resolved?.EffectiveWorkingPluginId ?? Guid.Empty,
                    InternalName    = resolved?.Manifest.InternalName    ?? item.InternalName,
                    RepoURL         = repoURL
                }
            );
        }

        return this.CreateFolder
        (
            string.IsNullOrWhiteSpace(customName) ?
                bundle.Name :
                customName,
            entries
        );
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
            var (installedByID, installedByInternalName) = BuildInstalledLookups(installed);

            var targetIDs  = new HashSet<Guid>();
            var active     = this.ActiveProfile;
            var anyChanged = false;

            foreach (var entry in folder.GetEntriesSnapshot())
            {
                var resolved = ResolveInstalledPlugin(entry.WorkingPluginID, entry.InternalName, installedByID, installedByInternalName);
                if (resolved == null)
                    continue;

                var id = resolved.EffectiveWorkingPluginId;
                targetIDs.Add(id);
                anyChanged |= active.SetPluginState(id, resolved.Manifest.InternalName, enabled);
            }

            if (anyChanged)
            {
                this.config.QueueSave();
                this.NotifyDataChanged();
            }

            if (targetIDs.Count == 0)
                return new ApplyResult(0, 0, 0);

            return await this.ApplyAllWantStatesCoreAsync(reason, targetIDs).ConfigureAwait(false);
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
    /// <param name="newGUID">插件工作 ID。</param>
    public void MigrateProfilesToGUIDsForPlugin(string internalName, Guid newGUID)
    {
        if (internalName.IsNullOrEmpty() || newGUID == Guid.Empty)
            return;

        var profileMigrated = false;
        foreach (var profile in this.Profiles)
            profileMigrated |= profile.MigrateEmptyGUID(internalName, newGUID);

        if (profileMigrated)
        {
            this.config.QueueSave();
            this.NotifyDataChanged();
        }

        foreach (var folder in this.Folders)
            folder.MigrateEmptyGUID(internalName, newGUID);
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
                if (entry.WorkingPluginID != Guid.Empty && !seen.Add(entry.WorkingPluginID))
                    throw new Exception($"Plugin '{entry.WorkingPluginID}'('{entry.InternalName}') is duplicated in profile '{profile.GUID}'('{profile.Name}')");
            }
        }
    }

    /// <summary>
    /// 查找指定 GUID 的方案。
    /// </summary>
    /// <param name="profileGUID">方案 GUID。</param>
    /// <returns>匹配的方案；未找到时返回 <see langword="null"/>。</returns>
    public PluginProfile? FindProfile(Guid profileGUID)
    {
        using (this.dataLock.EnterScope())
            return this.profiles.FirstOrDefault(x => x.GUID == profileGUID);
    }

    /// <summary>
    /// 查找指定 GUID 的文件夹。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <returns>匹配的文件夹；未找到时返回 <see langword="null"/>。</returns>
    public PluginFolder? FindFolder(Guid folderGUID)
    {
        using (this.dataLock.EnterScope())
            return this.folders.FirstOrDefault(x => x.GUID == folderGUID);
    }

    private async Task<ApplyResult> ApplyAllWantStatesCoreAsync(string reason, HashSet<Guid>? targetPluginIDs = null)
    {
        var succeeded = 0;
        var skipped   = 0;
        var failed    = 0;

        try
        {
            var wantedPluginIDs = this.ActiveProfile.GetEnabledPluginIDs();
            Log.Information
            (
                "Applying want states... (reason={Reason}, profile={Profile}, wantedCount={Count}, scoped={Scoped})",
                reason,
                this.ActiveProfile.Name,
                wantedPluginIDs.Count,
                targetPluginIDs != null
            );

            var pending = new List<PendingPluginApply>();
            var batchID = Guid.NewGuid();
            var pm      = Service<PluginManager>.Get();

            foreach (var installedPlugin in pm.InstalledPlugins)
            {
                var pluginID = installedPlugin.EffectiveWorkingPluginId;
                if (targetPluginIDs != null && !targetPluginIDs.Contains(pluginID))
                    continue;

                var wantThis = wantedPluginIDs.Contains(pluginID);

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

                var applyTask = pm.ApplyPluginRunningStateAsync(installedPlugin, wantThis, PluginLoadReason.Installer, batchId: batchID);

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
                pending.Add(new PendingPluginApply(installedPlugin, wantThis, applyTask));
            }

            foreach (var item in pending)
            {
                try
                {
                    var ran = await item.ApplyTask.ConfigureAwait(false);

                    if (!ran)
                    {
                        skipped++;
                        continue;
                    }

                    var matchedTarget = item.WantThis ?
                                            item.Plugin.IsLoaded :
                                            !item.Plugin.IsLoaded;
                    if (matchedTarget)
                        succeeded++;
                    else
                        failed++;
                }
                catch (Exception ex)
                {
                    failed++;
                    Log.Error(ex, "Couldn't apply state for plugin {Name}", item.Plugin.Manifest.InternalName);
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

    private static bool IsSameName(string left, string right) =>
        string.Equals(left, right, StringComparison.OrdinalIgnoreCase);

    private static string GenerateUniqueName(string baseName, IEnumerable<string> existingNames)
    {
        var used      = existingNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var candidate = baseName;

        for (var index = 2; used.Contains(candidate); index++)
            candidate = $"{baseName} ({index})";

        return candidate;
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
            Dictionary<Guid, LocalPlugin>?         installedByID           = null;
            Dictionary<string, List<LocalPlugin>>? installedByInternalName = null;
            if (pm != null)
                (installedByID, installedByInternalName) = BuildInstalledLookups(pm.InstalledPlugins);

            var wantedIDs       = this.ActiveProfile.GetEnabledPluginIDs();
            var foldersSnapshot = this.Folders;
            var membersByPlugin = new Dictionary<Guid, List<Guid>>();

            foreach (var folder in foldersSnapshot)
            {
                var folderGUID = folder.GUID;

                foreach (var entry in folder.GetEntriesSnapshot())
                {
                    var targetID = installedByID != null && installedByInternalName != null ?
                                       ResolveInstalledPlugin
                                           (entry.WorkingPluginID, entry.InternalName, installedByID, installedByInternalName)?.EffectiveWorkingPluginId ??
                                       entry.WorkingPluginID :
                                       entry.WorkingPluginID;

                    if (targetID == Guid.Empty)
                        continue;

                    if (!membersByPlugin.TryGetValue(targetID, out var members))
                    {
                        members                   = [];
                        membersByPlugin[targetID] = members;
                    }

                    if (!members.Contains(folderGUID))
                        members.Add(folderGUID);
                }
            }

            var newCache = new Dictionary<Guid, ProfilePluginSummary>(wantedIDs.Count + membersByPlugin.Count);

            foreach (var id in wantedIDs)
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

        if (this.config.FavoritePluginInternalName != null)
        {
            this.MigrateLegacyFavoritesLocked();
            changed = true;
        }

        var defaultModel = this.config.PluginProfiles.FirstOrDefault(x => x.GUID == DefaultProfileGUID);

        if (defaultModel == null)
        {
            defaultModel = new PluginProfileData
            {
                GUID = DefaultProfileGUID,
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

        // 旧版本允许重名，而指令按名称查找，因此加载时为后出现的重名项追加序号。默认方案的名称固定，优先占用。
        foreach (var model in this.config.PluginProfiles)
        {
            if (!ReferenceEquals(model, defaultModel))
            {
                var otherNames = this.profiles.Select(x => x.Name).Append(PluginProfile.DEFAULT_NAME);
                var uniqueName = GenerateUniqueName(model.Name, otherNames);
                changed    |= uniqueName != model.Name;
                model.Name =  uniqueName;
            }

            this.profiles.Add(new PluginProfile(model));
        }

        foreach (var model in this.config.PluginFolders)
        {
            var uniqueName = GenerateUniqueName(model.Name, this.folders.Select(x => x.Name));
            changed    |= uniqueName != model.Name;
            model.Name =  uniqueName;
            this.folders.Add(new PluginFolder(this, model));
        }

        var validProfileGUIDs = this.profiles.Select(x => x.GUID).ToHashSet();
        var seenCharacters    = new HashSet<ulong>();

        foreach (var binding in this.config.CharacterProfileBindings.ToArray())
        {
            if (binding.ContentID == 0 || !validProfileGUIDs.Contains(binding.ProfileGUID) || !seenCharacters.Add(binding.ContentID))
            {
                this.config.CharacterProfileBindings.Remove(binding);
                changed = true;
                continue;
            }

            this.characterBindings.Add(binding);
        }

        var active = this.profiles.FirstOrDefault(x => x.GUID == this.config.ActiveProfileGUID) ??
                     this.profiles.First(x => x.IsDefault);

        if (this.config.ActiveProfileGUID != active.GUID)
        {
            this.config.ActiveProfileGUID = active.GUID;
            changed                       = true;
        }

        if (changed)
            this.config.QueueSave();

        Interlocked.Increment(ref this.summaryGeneration);
        return active;
    }

    private void MigrateLegacyCollectionsLocked()
    {
        var defaultModel = new PluginProfileData
        {
            GUID = DefaultProfileGUID,
            Name = PluginProfile.DEFAULT_NAME
        };

        var seenDefaultIDs = new HashSet<Guid>();

        if (this.config.DefaultProfile is ProfileModelV1 legacyDefault)
        {
            foreach (var entry in legacyDefault.Plugins)
            {
                if (entry.WorkingPluginId == Guid.Empty || !seenDefaultIDs.Add(entry.WorkingPluginId))
                    continue;

                defaultModel.Plugins.Add
                (
                    new PluginProfileEntry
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
                    var migratedProfile = new PluginProfileData
                    {
                        GUID = modelV1.Guid == Guid.Empty || modelV1.Guid == DefaultProfileGUID ?
                                   Guid.NewGuid() :
                                   modelV1.Guid,
                        Name = name
                    };

                    var byID = new Dictionary<Guid, PluginProfileEntry>();

                    foreach (var baseEntry in defaultModel.Plugins)
                    {
                        var copy = new PluginProfileEntry
                        {
                            WorkingPluginID = baseEntry.WorkingPluginID,
                            InternalName    = baseEntry.InternalName,
                            IsEnabled       = baseEntry.IsEnabled
                        };
                        migratedProfile.Plugins.Add(copy);
                        byID[copy.WorkingPluginID] = copy;
                    }

                    foreach (var entry in modelV1.Plugins)
                    {
                        if (entry.WorkingPluginId == Guid.Empty)
                            continue;

                        if (byID.TryGetValue(entry.WorkingPluginId, out var existing))
                            existing.IsEnabled = entry.IsEnabled;
                        else
                        {
                            var added = new PluginProfileEntry
                            {
                                WorkingPluginID = entry.WorkingPluginId,
                                InternalName    = entry.InternalName,
                                IsEnabled       = entry.IsEnabled
                            };
                            migratedProfile.Plugins.Add(added);
                            byID[added.WorkingPluginID] = added;
                        }
                    }

                    this.config.PluginProfiles.Add(migratedProfile);

                    foreach (var ch in modelV1.EnabledCharacters)
                    {
                        if (ch.ContentId == 0)
                            continue;

                        this.config.CharacterProfileBindings.Add
                        (
                            new CharacterProfileBinding
                            {
                                ContentID   = ch.ContentId,
                                DisplayName = ch.DisplayName,
                                ServerName  = ch.ServerName,
                                ProfileGUID = migratedProfile.GUID
                            }
                        );
                    }
                }
                else
                {
                    var migratedFolder = new PluginFolderData
                    {
                        GUID = modelV1.Guid == Guid.Empty ?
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
                            new PluginFolderEntry
                            {
                                WorkingPluginID = entry.WorkingPluginId,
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

    private void MigrateLegacyFavoritesLocked()
    {
        var seen    = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var entries = new List<PluginFolderEntry>();

        foreach (var rawName in this.config.FavoritePluginInternalName!)
        {
            if (string.IsNullOrWhiteSpace(rawName))
                continue;

            var name = rawName.Trim();
            if (!seen.Add(name))
                continue;

            entries.Add
            (
                new PluginFolderEntry
                {
                    WorkingPluginID = Guid.Empty,
                    InternalName    = name
                }
            );
        }

        if (entries.Count > 0)
        {
            var migratedFolder = new PluginFolderData
            {
                GUID    = Guid.NewGuid(),
                Name    = "收藏",
                Plugins = entries
            };
            this.config.PluginFolders.Insert(0, migratedFolder);
            Log.Information("Migrated {Count} legacy favorite plugin(s) into folder '{Name}'", entries.Count, migratedFolder.Name);
        }

        this.config.FavoritePluginInternalName = null;
    }

    /// <summary>
    /// 重命名方案或文件夹的结果。
    /// </summary>
    internal enum RenameResult
    {
        /// <summary>
        /// 重命名成功。
        /// </summary>
        Success,

        /// <summary>
        /// 目标不存在、不可重命名或名称为空。
        /// </summary>
        Invalid,

        /// <summary>
        /// 名称已被其他方案或文件夹使用。
        /// </summary>
        NameInUse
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
    /// <param name="ContentID">角色 Content ID。</param>
    /// <param name="DisplayName">角色显示名。</param>
    /// <param name="ServerName">服务器名称。</param>
    /// <param name="ProfileGUID">绑定的方案 GUID。</param>
    internal readonly record struct CharacterBinding
    (
        ulong  ContentID,
        string DisplayName,
        string ServerName,
        Guid   ProfileGUID
    );

    private readonly record struct PendingPluginApply
    (
        LocalPlugin Plugin,
        bool        WantThis,
        Task<bool>  ApplyTask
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
