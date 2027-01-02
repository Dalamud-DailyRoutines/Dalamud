using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Dalamud.Game.Player;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Profiles.Models;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Utility;
using Dalamud.Utility.Internal;
using PluginProfile = Dalamud.Plugin.Internal.Profiles.PluginProfile;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;

/// <summary>
/// 插件方案（单选套装）、角色一对一绑定、自定义文件夹与分享包管理服务。
/// </summary>
internal sealed class ProfileService : IDisposable
{
    private static readonly ModuleLog Log = ModuleLog.Create<ProfileService>();

    private readonly InstallerRuntimeContext runtime;
    private readonly PluginOperationService  operations;

    /// <summary>
    /// Initializes a new instance of the <see cref="ProfileService"/> class.
    /// </summary>
    /// <param name="runtime">共享运行时上下文。</param>
    /// <param name="operations">插件操作服务。</param>
    public ProfileService(InstallerRuntimeContext runtime, PluginOperationService operations)
    {
        this.runtime              =  runtime    ?? throw new ArgumentNullException(nameof(runtime));
        this.operations           =  operations ?? throw new ArgumentNullException(nameof(operations));
        this.runtime.StateChanged += this.OnRuntimeStateChanged;
    }

    /// <summary>
    /// 当方案、角色绑定或文件夹数据变更时触发。
    /// </summary>
    public event Action? OverviewChanged;

    /// <summary>
    /// Gets a value indicating whether 方案管理器正在批量应用插件状态。
    /// </summary>
    public bool IsBusy => this.runtime.ProfilesBusy;

    /// <inheritdoc/>
    public void Dispose() =>
        this.runtime.StateChanged -= this.OnRuntimeStateChanged;

    /// <summary>
    /// 获取当前插件方案与角色绑定概览。
    /// </summary>
    /// <returns>方案概览快照。</returns>
    public ProfileOverview GetProfileOverview()
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return new ProfileOverview(ProfileManager.DefaultProfileGUID, PluginProfile.DEFAULT_NAME, [], [], 0, null, null, false);

        var     player                = Service<PlayerState>.GetNullable();
        var     currentCID            = ProfileManager.FindApplicableContentIDFromGameState() ?? 0;
        string? currentCharName       = null;
        string? currentCharServerName = null;

        if (player is { IsLoaded: true })
        {
            if (!string.IsNullOrEmpty(player.CharacterName))
                currentCharName = player.CharacterName;

            if (player.HomeWorld.IsValid)
            {
                var worldName = player.HomeWorld.Value.Name.ToString();
                if (!string.IsNullOrEmpty(worldName))
                    currentCharServerName = worldName;
            }
        }

        var            pm           = this.runtime.GetPluginManager();
        HashSet<Guid>? installedIDs = null;

        if (pm != null)
        {
            installedIDs = this.runtime.WithCatalog
            (
                pm,
                currentCatalog => currentCatalog.Installed
                                                .Select(p => p.EffectiveWorkingPluginId)
                                                .Where(id => id != Guid.Empty)
                                                .ToHashSet()
            );
        }

        var activeProfile = prof.ActiveProfile;
        var boundForChar  = prof.GetBoundProfileGUID(currentCID);
        var profileList   = prof.Profiles;
        var nameByGUID    = new Dictionary<Guid, string>(profileList.Count);
        var items         = new List<ProfileItem>(profileList.Count);

        foreach (var profile in profileList)
        {
            nameByGUID[profile.GUID] = profile.Name;
            var enabledIDs = profile.GetEnabledPluginIDs();
            var enabledCount = installedIDs == null ?
                                   enabledIDs.Count :
                                   enabledIDs.Count(installedIDs.Contains);
            items.Add
            (
                new ProfileItem
                (
                    profile.GUID,
                    profile.Name,
                    profile.IsDefault,
                    profile.GUID == activeProfile.GUID,
                    enabledCount,
                    boundForChar.HasValue && boundForChar.Value == profile.GUID
                )
            );
        }

        var bindings = new List<CharacterProfileBindingItem>();

        foreach (var binding in prof.CharacterBindings)
        {
            bindings.Add
            (
                new CharacterProfileBindingItem
                (
                    binding.ContentID,
                    binding.DisplayName,
                    binding.ServerName,
                    binding.ProfileGUID,
                    nameByGUID.GetValueOrDefault(binding.ProfileGUID, PluginProfile.DEFAULT_NAME)
                )
            );
        }

        return new ProfileOverview
        (
            activeProfile.GUID,
            activeProfile.Name,
            items,
            bindings,
            currentCID,
            currentCharName,
            currentCharServerName,
            prof.IsBusy
        );
    }

    /// <summary>
    /// 获取所有自定义文件夹摘要列表。
    /// </summary>
    /// <returns>文件夹摘要列表。</returns>
    public IReadOnlyList<PluginFolderItem> GetFolders()
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return [];

        return this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var (installedByID, installedByName) = ProfileManager.BuildInstalledLookups(currentCatalog.Installed);
                var folders = prof.Folders;
                var list    = new List<PluginFolderItem>(folders.Count);

                foreach (var folder in folders)
                {
                    var installedCount = 0;
                    var missingCount   = 0;

                    foreach (var entry in folder.GetEntriesSnapshot())
                    {
                        if (ProfileManager.ResolveInstalledPlugin(entry.WorkingPluginID, entry.InternalName, installedByID, installedByName) != null)
                            installedCount++;
                        else
                            missingCount++;
                    }

                    list.Add(new PluginFolderItem(folder.GUID, folder.Name, installedCount, missingCount));
                }

                return (IReadOnlyList<PluginFolderItem>)list;
            }
        );
    }

    /// <summary>
    /// 获取指定插件在所有自定义文件夹中的归属状态（不依赖详情缓存）。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <returns>文件夹归属列表。</returns>
    public IReadOnlyList<PluginFolderMembership> GetPluginFolderMemberships(Guid workingPluginID, string internalName)
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return [];

        return this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var installedIDs = currentCatalog.Installed.Select(p => p.EffectiveWorkingPluginId).Where(id => id != Guid.Empty).ToHashSet();
                var folders      = prof.Folders;
                var list         = new List<PluginFolderMembership>(folders.Count);

                foreach (var folder in folders)
                    list.Add(new PluginFolderMembership(folder.GUID, folder.Name, folder.ContainsPlugin(workingPluginID, internalName, installedIDs)));

                return (IReadOnlyList<PluginFolderMembership>)list;
            }
        );
    }

    /// <summary>
    /// 切换到指定插件方案。
    /// </summary>
    /// <param name="profileGUID">目标方案 GUID。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SwitchProfile(Guid profileGUID)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult.Fail("方案管理器尚未就绪。");

        var target = prof.FindProfile(profileGUID);
        if (target == null)
            return CommandResult.Fail("未找到指定方案。");

        if (target.GUID == prof.ActiveProfileGUID)
            return CommandResult.Ok();

        this.RunMutation
        (
            prof,
            async manager =>
            {
                var result = await manager.SwitchProfileAsync(profileGUID, "SwitchProfileUI").ConfigureAwait(false);

                if (result.Failed > 0 || result.Skipped > 0)
                {
                    InstallerRuntimeContext.NotifyUser
                    (
                        $"切换到了方案“{target.Name}”（成功{result.Succeeded}个，跳过{result.Skipped}个，失败{result.Failed}个）。",
                        "切换方案",
                        NotificationType.Warning
                    );
                }
                else
                    InstallerRuntimeContext.NotifyUser($"切换到了方案“{target.Name}”。", "切换方案", NotificationType.Success);
            },
            "切换方案",
            "无法切换方案"
        );

        return CommandResult.Ok();
    }

    /// <summary>
    /// 创建新方案（可选复制指定源方案）。
    /// </summary>
    /// <param name="name">方案名称。</param>
    /// <param name="copyFromProfileGUID">可选源方案 GUID。</param>
    /// <param name="switchImmediately">创建后是否立即切换至该方案。</param>
    /// <returns>包含新建方案 GUID 的命令结果。</returns>
    public CommandResult<Guid> CreateProfile(string? name, Guid? copyFromProfileGUID = null, bool switchImmediately = false)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult<Guid>.Fail("方案管理器尚未就绪。");

        var source = copyFromProfileGUID.HasValue ?
                         prof.FindProfile(copyFromProfileGUID.Value) :
                         null;
        var created = prof.CreateProfile(name, source);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);

        if (switchImmediately)
            this.SwitchProfile(created.GUID);

        return CommandResult<Guid>.Ok(created.GUID);
    }

    /// <summary>
    /// 从统一分组（仓库或自定义文件夹）创建一个新方案，将该分组内已安装插件设为启用。
    /// </summary>
    /// <param name="kind">分组类型。</param>
    /// <param name="key">分组键。</param>
    /// <param name="customName">可选自定义名称。</param>
    /// <returns>包含新建方案 GUID 的命令结果。</returns>
    public CommandResult<Guid> CreateProfileFromGroup(PluginListGroupKind kind, string key, string? customName = null)
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return CommandResult<Guid>.Fail("方案管理器尚未就绪。");

        var (groupName, plugins) = this.ResolveGroupPlugins(pm, prof, kind, key);
        if (plugins.Count == 0)
            return CommandResult<Guid>.Fail("该分组中没有已安装的插件。");

        var created = prof.CreateProfileFromEnabledPlugins(customName ?? groupName, plugins);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        InstallerRuntimeContext.NotifyUser($"创建了方案“{created.Name}”。", "新建方案", NotificationType.Success);
        return CommandResult<Guid>.Ok(created.GUID);
    }

    /// <summary>
    /// 重命名自定义方案。
    /// </summary>
    /// <param name="profileGUID">方案 GUID。</param>
    /// <param name="newName">新名称。</param>
    /// <returns>命令结果。</returns>
    public CommandResult RenameProfile(Guid profileGUID, string newName)
    {
        var trimmed = newName?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
            return CommandResult.Fail("方案名称不能为空。");

        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult.Fail("方案管理器尚未就绪。");

        switch (prof.RenameProfile(profileGUID, trimmed))
        {
            case ProfileManager.RenameResult.NameInUse:
                return CommandResult.Fail($"已有名为“{trimmed}”的方案。");
            case ProfileManager.RenameResult.Invalid:
                return CommandResult.Fail("无法重命名此方案。");
        }

        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 删除自定义方案。
    /// </summary>
    /// <param name="profileGUID">方案 GUID。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult DeleteProfile(Guid profileGUID)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult.Fail("方案管理器尚未就绪。");

        if (profileGUID == ProfileManager.DefaultProfileGUID)
            return CommandResult.Fail("无法删除默认方案。");

        this.RunMutation
        (
            prof,
            async manager => await manager.DeleteProfileAsync(profileGUID).ConfigureAwait(false),
            "删除方案",
            "无法删除方案"
        );

        return CommandResult.Ok();
    }

    /// <summary>
    /// 绑定角色至指定方案。
    /// </summary>
    /// <param name="contentID">角色 ContentId。</param>
    /// <param name="displayName">角色显示名。</param>
    /// <param name="serverName">服务器名。</param>
    /// <param name="profileGUID">方案 GUID。</param>
    /// <returns>命令结果。</returns>
    public CommandResult BindCharacter(ulong contentID, string displayName, string serverName, Guid profileGUID)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult.Fail("方案管理器尚未就绪。");

        if (!prof.BindCharacterToProfile(contentID, displayName, serverName, profileGUID))
            return CommandResult.Fail("无法绑定角色到此方案。");

        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 解除角色的方案绑定。
    /// </summary>
    /// <param name="contentID">角色 ContentId。</param>
    /// <returns>命令结果。</returns>
    public CommandResult UnbindCharacter(ulong contentID)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult.Fail("方案管理器尚未就绪。");

        prof.UnbindCharacter(contentID);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 将指定插件在所有方案中统一启用或禁用。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="enabled">目标状态。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SetPluginEnabledInAllProfiles(string pluginKey, bool enabled)
    {
        var prof   = this.runtime.GetProfileManager();
        var plugin = this.runtime.FindLocalPlugin(pluginKey);
        if (prof == null || plugin == null)
            return CommandResult.Fail("未找到指定插件。");

        this.RunMutation
        (
            prof,
            async manager =>
            {
                await manager.SetPluginEnabledInAllProfilesAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, enabled)
                             .ConfigureAwait(false);
                InstallerRuntimeContext.NotifyUser
                (
                    enabled ?
                        $"在所有方案中启用了“{plugin.Name}”。" :
                        $"在所有方案中禁用了“{plugin.Name}”。",
                    "同步插件状态",
                    NotificationType.Success
                );
            },
            "同步所有方案插件状态",
            "无法同步插件状态"
        );

        return CommandResult.Ok();
    }

    /// <summary>
    /// 创建新的空白文件夹。
    /// </summary>
    /// <param name="name">文件夹名称。</param>
    /// <returns>包含新建文件夹 GUID 的命令结果。</returns>
    public CommandResult<Guid> CreateFolder(string? name = null)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult<Guid>.Fail("方案管理器尚未就绪。");

        var created = prof.CreateFolder(name);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult<Guid>.Ok(created.GUID);
    }

    /// <summary>
    /// 将当前方案中所有已启用插件保存为一个新文件夹。
    /// </summary>
    /// <param name="name">可选文件夹名称。</param>
    /// <returns>包含新建文件夹 GUID 的命令结果。</returns>
    public CommandResult<Guid> CreateFolderFromActiveProfile(string? name = null)
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return CommandResult<Guid>.Fail("方案管理器尚未就绪。");

        var entries = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var list = new List<PluginFolderEntry>();

                foreach (var plugin in currentCatalog.Installed)
                {
                    if (!prof.GetWantStateFast(plugin.EffectiveWorkingPluginId))
                        continue;

                    list.Add
                    (
                        new PluginFolderEntry
                        {
                            WorkingPluginID = plugin.EffectiveWorkingPluginId,
                            InternalName    = plugin.Manifest.InternalName,
                            RepoURL = plugin.IsDev ?
                                          null :
                                          plugin.Manifest.InstalledFromUrl
                        }
                    );
                }

                return list;
            }
        );

        var created = prof.CreateFolder
        (
            string.IsNullOrWhiteSpace(name) ?
                prof.ActiveProfile.Name :
                name,
            entries
        );
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult<Guid>.Ok(created.GUID);
    }

    /// <summary>
    /// 重命名自定义文件夹。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <param name="newName">新名称。</param>
    /// <returns>命令结果。</returns>
    public CommandResult RenameFolder(Guid folderGUID, string newName)
    {
        var trimmed = newName?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
            return CommandResult.Fail("文件夹名称不能为空。");

        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult.Fail("方案管理器尚未就绪。");

        switch (prof.RenameFolder(folderGUID, trimmed))
        {
            case ProfileManager.RenameResult.NameInUse:
                return CommandResult.Fail($"已有名为“{trimmed}”的文件夹。");
            case ProfileManager.RenameResult.Invalid:
                return CommandResult.Fail("未找到指定文件夹。");
        }

        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 删除自定义文件夹。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <returns>命令结果。</returns>
    public CommandResult DeleteFolder(Guid folderGUID)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null || !prof.DeleteFolder(folderGUID))
            return CommandResult.Fail("未找到指定文件夹。");

        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 调整自定义文件夹顺序。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <param name="targetIndex">目标位置下标。</param>
    /// <returns>命令结果。</returns>
    public CommandResult MoveFolder(Guid folderGUID, int targetIndex)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult.Fail("方案服务尚未就绪。");

        if (prof.FindFolder(folderGUID) == null)
            return CommandResult.Fail("未找到目标文件夹。");

        if (prof.MoveFolder(folderGUID, targetIndex))
            this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);

        return CommandResult.Ok();
    }

    /// <summary>
    /// 将插件加入或移出指定自定义文件夹。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="folderGUID">目标文件夹 GUID。</param>
    /// <param name="add">是否加入。</param>
    /// <returns>命令结果。</returns>
    public CommandResult TogglePluginInFolder(string pluginKey, Guid folderGUID, bool add)
    {
        var prof   = this.runtime.GetProfileManager();
        var plugin = this.runtime.FindLocalPlugin(pluginKey);
        if (prof == null || plugin == null)
            return CommandResult.Fail("未找到指定插件。");

        var folder = prof.FindFolder(folderGUID);
        if (folder == null)
            return CommandResult.Fail("未找到指定文件夹。");

        var (installedIDs, _) = this.runtime.GetInstalledIDSetAndName(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName);

        if (add)
        {
            folder.AddOrUpdatePlugin
            (
                plugin.EffectiveWorkingPluginId,
                plugin.Manifest.InternalName,
                plugin.IsDev ?
                    null :
                    plugin.Manifest.InstalledFromUrl,
                installedIDs
            );
        }
        else
            folder.RemovePlugin(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, installedIDs);

        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 将指定插件从所有自定义文件夹中移除。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令结果。</returns>
    public CommandResult RemovePluginFromAllFolders(string pluginKey)
    {
        var prof   = this.runtime.GetProfileManager();
        var plugin = this.runtime.FindLocalPlugin(pluginKey);
        if (prof == null || plugin == null)
            return CommandResult.Fail("未找到指定插件。");

        var (installedIDs, _) = this.runtime.GetInstalledIDSetAndName(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName);
        foreach (var folder in prof.Folders)
            folder.RemovePlugin(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, installedIDs);

        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 从统一分组（仓库或自定义文件夹）导出 DP2 分享码。
    /// </summary>
    /// <param name="kind">分组类型。</param>
    /// <param name="key">分组键。</param>
    /// <returns>包含 DP2 分享码的命令结果。</returns>
    public CommandResult<string> ExportShareCodeFromGroup(PluginListGroupKind kind, string key)
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return CommandResult<string>.Fail("方案管理器尚未就绪。");

        if (kind == PluginListGroupKind.Folder && Guid.TryParse(key, out var folderGUID))
        {
            var folder = prof.FindFolder(folderGUID);
            if (folder == null)
                return CommandResult<string>.Fail("未找到指定文件夹。");

            var code = this.runtime.WithCatalog
            (
                pm,
                currentCatalog =>
                {
                    var (byID, byName) = ProfileManager.BuildInstalledLookups(currentCatalog.Installed);
                    return folder.ExportShareCode(byID, byName);
                }
            );
            return CommandResult<string>.Ok(code);
        }

        var (groupName, plugins) = this.ResolveGroupPlugins(pm, prof, kind, key);
        if (plugins.Count == 0)
            return CommandResult<string>.Fail("该分组中没有可导出的插件。");

        var entries = plugins.Select
        (p => new PluginShareBundle.BundleEntry
            {
                InternalName = p.Manifest.InternalName,
                RepoURL = p.IsDev ?
                              null :
                              p.Manifest.InstalledFromUrl
            }
        );

        return CommandResult<string>.Ok(PluginShareBundle.Serialize(groupName, entries));
    }

    /// <summary>
    /// 解析分享码并生成导入预览（含缺失插件候选仓库匹配）。
    /// </summary>
    /// <param name="shareCode">DP2 或旧版 DP1 分享码。</param>
    /// <returns>导入预览；无效时返回失败结果。</returns>
    public CommandResult<ShareBundleImportPreview> PreviewImportShareCode(string? shareCode)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return CommandResult<ShareBundleImportPreview>.Fail("插件管理器尚未就绪。");

        var bundle = PluginShareBundle.Deserialize(shareCode);
        if (bundle == null)
            return CommandResult<ShareBundleImportPreview>.Fail("分享码无效或格式不受支持。");

        var preview = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var (installedByID, installedByName) = ProfileManager.BuildInstalledLookups(currentCatalog.Installed);
                var availableByName = BuildAvailableByInternalName(currentCatalog);
                var repoNames       = new RepoDisplayNames(this.runtime.Configuration);

                var installedCount = 0;
                var missing        = new List<MissingFolderPlugin>();

                foreach (var item in bundle.Plugins)
                {
                    if (ProfileManager.ResolveInstalledPlugin(Guid.Empty, item.InternalName, installedByID, installedByName) != null)
                    {
                        installedCount++;
                        continue;
                    }

                    var candidates = BuildMissingCandidates(currentCatalog, pm, availableByName, repoNames, item.InternalName, item.RepoURL);
                    missing.Add(new MissingFolderPlugin(item.InternalName, item.RepoURL, candidates));
                }

                return new ShareBundleImportPreview(bundle.Name, bundle.Plugins.Count, installedCount, missing);
            }
        );

        return CommandResult<ShareBundleImportPreview>.Ok(preview);
    }

    /// <summary>
    /// 确认导入分享码：创建新文件夹，并可选批量提交缺失插件安装任务。
    /// </summary>
    /// <param name="shareCode">分享码。</param>
    /// <param name="customFolderName">可选覆盖文件夹名称。</param>
    /// <param name="selectedPluginKeyByInternalName">多候选来源时用户选择的来源键映射。</param>
    /// <param name="installMissing">是否立即提交缺失插件安装。</param>
    /// <returns>包含新建文件夹 GUID 的命令结果。</returns>
    public CommandResult<Guid> ConfirmImportShareCode
    (
        string                               shareCode,
        string?                              customFolderName,
        IReadOnlyDictionary<string, string>? selectedPluginKeyByInternalName,
        bool                                 installMissing
    )
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult<Guid>.Fail("方案管理器尚未就绪。");

        var imported = prof.ImportFolderFromShareCode(shareCode, customFolderName);
        if (imported == null)
            return CommandResult<Guid>.Fail("分享码无效或格式不受支持。");

        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);

        if (installMissing)
            this.InstallFolderMissingPlugins(imported.GUID, selectedPluginKeyByInternalName);

        return CommandResult<Guid>.Ok(imported.GUID);
    }

    /// <summary>
    /// 获取指定自定义文件夹中尚未安装的缺失插件列表及其候选源。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <returns>缺失插件列表。</returns>
    public IReadOnlyList<MissingFolderPlugin> GetFolderMissingPlugins(Guid folderGUID)
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return [];

        var folder = prof.FindFolder(folderGUID);
        if (folder == null)
            return [];

        return this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var (installedByID, installedByName) = ProfileManager.BuildInstalledLookups(currentCatalog.Installed);
                var availableByName = BuildAvailableByInternalName(currentCatalog);
                var repoNames       = new RepoDisplayNames(this.runtime.Configuration);
                var missing         = new List<MissingFolderPlugin>();

                foreach (var entry in folder.GetEntriesSnapshot())
                {
                    if (ProfileManager.ResolveInstalledPlugin(entry.WorkingPluginID, entry.InternalName, installedByID, installedByName) != null)
                        continue;

                    var candidates = BuildMissingCandidates(currentCatalog, pm, availableByName, repoNames, entry.InternalName, entry.RepoURL);
                    missing.Add(new MissingFolderPlugin(entry.InternalName, entry.RepoURL, candidates));
                }

                return (IReadOnlyList<MissingFolderPlugin>)missing;
            }
        );
    }

    /// <summary>
    /// 为指定文件夹批量提交缺失插件安装任务。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <param name="selectedPluginKeyByInternalName">可选来源选择映射。</param>
    /// <returns>命令结果。</returns>
    public CommandResult InstallFolderMissingPlugins
    (
        Guid                                 folderGUID,
        IReadOnlyDictionary<string, string>? selectedPluginKeyByInternalName = null
    )
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return CommandResult.Fail("插件管理器尚未就绪。");

        if (pm.SafeMode)
            return CommandResult.Fail("安全模式下无法安装插件。");

        var missingPlugins = this.GetFolderMissingPlugins(folderGUID);
        if (missingPlugins.Count == 0)
            return CommandResult.Ok();

        var selectedLookup = selectedPluginKeyByInternalName != null ?
                                 new Dictionary<string, string>(selectedPluginKeyByInternalName, StringComparer.OrdinalIgnoreCase) :
                                 null;

        var defaultTestingByKey = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var map = new Dictionary<string, bool>(StringComparer.Ordinal);

                foreach (var item in missingPlugins)
                {
                    foreach (var candidate in item.Candidates)
                    {
                        if (currentCatalog.AvailableByKey.TryGetValue(candidate.PluginKey, out var manifest))
                            map[candidate.PluginKey] = PluginCapabilities.GetDefaultUseTesting(manifest, pm);
                    }
                }

                return map;
            }
        );

        var submitted = 0;
        var skipped   = 0;

        foreach (var missing in missingPlugins)
        {
            if (missing.Candidates.Count == 0)
            {
                skipped++;
                continue;
            }

            MissingPluginCandidate? chosen = null;
            if (selectedLookup != null && selectedLookup.TryGetValue(missing.InternalName, out var selectedKey))
                chosen = missing.Candidates.FirstOrDefault(c => string.Equals(c.PluginKey, selectedKey, StringComparison.Ordinal));
            else if (missing.Candidates.Count == 1)
                chosen = missing.Candidates[0];
            else if (!string.IsNullOrWhiteSpace(missing.PreferredRepoURL))
                chosen = missing.Candidates.FirstOrDefault(c => string.Equals(c.RepoURL, missing.PreferredRepoURL, StringComparison.OrdinalIgnoreCase));

            if (chosen == null)
            {
                skipped++;
                continue;
            }

            var useTesting = defaultTestingByKey.GetValueOrDefault(chosen.PluginKey);
            if (this.operations.SubmitInstall(chosen.RepoURL, missing.InternalName, useTesting).Success)
                submitted++;
            else
                skipped++;
        }

        switch (submitted, skipped)
        {
            case (> 0, > 0):
                InstallerRuntimeContext.NotifyUser($"提交了{submitted}个缺失插件的安装任务，跳过了{skipped}个。", "安装缺失插件", NotificationType.Warning);
                break;
            case (> 0, _):
                InstallerRuntimeContext.NotifyUser($"提交了{submitted}个缺失插件的安装任务。", "安装缺失插件", NotificationType.Success);
                break;
            default:
                InstallerRuntimeContext.NotifyUser("没有可安装的缺失插件。", "安装缺失插件", NotificationType.Info);
                break;
        }

        return CommandResult.Ok();
    }

    private (string GroupName, List<LocalPlugin> Plugins) ResolveGroupPlugins
    (
        PluginManager       pm,
        ProfileManager      prof,
        PluginListGroupKind kind,
        string              key
    ) =>
        this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                switch (kind)
                {
                    case PluginListGroupKind.Repo:
                    {
                        var repoName = new RepoDisplayNames(this.runtime.Configuration).Resolve(key);
                        var matched = currentCatalog.Installed
                                                    .Where(p => PluginOperationRunner.MatchesRepoKey(p, key))
                                                    .ToList();
                        return (repoName, matched);
                    }

                    case PluginListGroupKind.Folder when Guid.TryParse(key, out var folderGUID):
                    {
                        var folder = prof.FindFolder(folderGUID);
                        if (folder == null)
                            return (string.Empty, []);

                        var (byID, byName) = ProfileManager.BuildInstalledLookups(currentCatalog.Installed);
                        var matched = new List<LocalPlugin>();

                        foreach (var entry in folder.GetEntriesSnapshot())
                        {
                            var resolved = ProfileManager.ResolveInstalledPlugin(entry.WorkingPluginID, entry.InternalName, byID, byName);
                            if (resolved != null && !matched.Contains(resolved))
                                matched.Add(resolved);
                        }

                        return (folder.Name, matched);
                    }

                    case PluginListGroupKind.Uncategorized:
                    {
                        var matched = currentCatalog.Installed
                                                    .Where(p => !prof.IsInAnyCustomFolder(p.EffectiveWorkingPluginId))
                                                    .ToList();
                        return ("未分类", matched);
                    }

                    default:
                        return (string.Empty, []);
                }
            }
        );

    private static Dictionary<string, List<RemotePluginManifest>> BuildAvailableByInternalName(PluginCatalog catalog)
    {
        var map = new Dictionary<string, List<RemotePluginManifest>>(StringComparer.OrdinalIgnoreCase);

        foreach (var manifest in catalog.Available)
        {
            if (!map.TryGetValue(manifest.InternalName, out var list))
            {
                list                       = [];
                map[manifest.InternalName] = list;
            }

            list.Add(manifest);
        }

        return map;
    }

    private static List<MissingPluginCandidate> BuildMissingCandidates
    (
        PluginCatalog                                  catalog,
        PluginManager                                  pm,
        Dictionary<string, List<RemotePluginManifest>> availableByName,
        RepoDisplayNames                               repoNames,
        string                                         internalName,
        string?                                        preferredRepoURL
    )
    {
        var candidates = new List<MissingPluginCandidate>();
        if (string.IsNullOrEmpty(internalName) || !availableByName.TryGetValue(internalName, out var remotes))
            return candidates;

        foreach (var m in remotes)
        {
            var useTesting = PluginCapabilities.GetDefaultUseTesting(m, pm);
            var caps       = PluginCapabilities.ForAvailable(catalog, m, pm, useTesting);
            if (!caps.CanInstall)
                continue;

            var repoURL = m.SourceRepo.PluginMasterUrl;
            var version = useTesting ?
                              m.TestingAssemblyVersion ?? m.AssemblyVersion :
                              m.AssemblyVersion        ?? m.TestingAssemblyVersion;

            candidates.Add
            (
                new MissingPluginCandidate
                (
                    PluginOperationKeys.GetRemotePluginKey(repoURL, m.InternalName),
                    repoURL,
                    repoNames.Resolve(repoURL),
                    version?.ToString() ?? string.Empty,
                    m.Name
                )
            );
        }

        // 若分享码中携带了推荐来源仓库，优先排在首位
        if (!string.IsNullOrWhiteSpace(preferredRepoURL) && candidates.Count > 1)
        {
            candidates.Sort
            ((a, b) =>
                {
                    var aPreferred = string.Equals(a.RepoURL, preferredRepoURL, StringComparison.OrdinalIgnoreCase);
                    var bPreferred = string.Equals(b.RepoURL, preferredRepoURL, StringComparison.OrdinalIgnoreCase);
                    return bPreferred.CompareTo(aPreferred);
                }
            );
        }

        return candidates;
    }

    private void RunMutation
    (
        ProfileManager             prof,
        Func<ProfileManager, Task> action,
        string                     logAction,
        string                     defaultErrorTitle
    ) =>
        _ = Task.Run
        (async () =>
            {
                try
                {
                    await action(prof).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "{Action}失败", logAction);
                    var (_, message) = PluginOperationTracker.ClassifyException(ex);
                    InstallerRuntimeContext.NotifyUser($"{defaultErrorTitle}：{message}", defaultErrorTitle, NotificationType.Error);
                }
                finally
                {
                    this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
                }
            }
        );

    private void OnRuntimeStateChanged(InstallerStateChangeKind changeKind)
    {
        if ((changeKind & (InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Profiles)) != 0)
            this.OverviewChanged?.InvokeSafely();
    }
}
