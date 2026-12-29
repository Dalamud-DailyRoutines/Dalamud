using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Player;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;

/// <summary>
/// 插件合集（Profile/Preset）管理服务：概览投影、增删改查、导入导出、应用停用、缺失插件安装与角色绑定。
/// </summary>
internal sealed class ProfilePresetService : IDisposable
{
    private static readonly ModuleLog Log = ModuleLog.Create<ProfilePresetService>();

    private readonly InstallerRuntimeContext runtime;
    private readonly PluginOperationService  operations;

    /// <summary>
    /// Initializes a new instance of the <see cref="ProfilePresetService"/> class.
    /// </summary>
    /// <param name="runtime">共享运行时上下文。</param>
    /// <param name="operations">插件操作服务（用于安装合集缺失插件）。</param>
    public ProfilePresetService(InstallerRuntimeContext runtime, PluginOperationService operations)
    {
        this.runtime              =  runtime    ?? throw new ArgumentNullException(nameof(runtime));
        this.operations           =  operations ?? throw new ArgumentNullException(nameof(operations));
        this.runtime.StateChanged += this.OnRuntimeStateChanged;
    }

    /// <summary>
    /// 当合集或已安装插件状态变化导致合集概览需要刷新时触发。
    /// </summary>
    public event Action? OverviewChanged;

    /// <summary>
    /// Gets a value indicating whether 合集管理器正在应用合集。
    /// </summary>
    public bool IsBusy => this.runtime.ProfilesBusy;

    /// <summary>
    /// Gets a value indicating whether 全局合集功能总开关已开启。
    /// </summary>
    public bool IsEnabled => this.runtime.Configuration.ProfilesEnabled;

    /// <inheritdoc/>
    public void Dispose() =>
        this.runtime.StateChanged -= this.OnRuntimeStateChanged;

    /// <summary>
    /// 设置全局合集功能总开关状态。
    /// </summary>
    /// <param name="enabled">是否启用合集功能。</param>
    public void SetEnabled(bool enabled) =>
        this.runtime.MutateConfiguration
        (
            config =>
            {
                if (config.ProfilesEnabled == enabled)
                    return false;

                config.ProfilesEnabled = enabled;
                return true;
            },
            InstallerStateChangeKind.Profiles
        );

    /// <summary>
    /// 获取所有自定义合集及缺失插件候选概览。
    /// </summary>
    /// <returns>合集管理概览 DTO。</returns>
    public PresetOverview GetOverview()
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return new PresetOverview([], false, 0, null, null);

        return this.runtime.WithCatalog
        (
            pm,
            currentCatalog => BuildOverview(currentCatalog, prof, pm, this.runtime.Configuration)
        );
    }

    /// <summary>
    /// 获取供合集编辑器使用的已安装插件摘要列表（不影响主列表单槽查询缓存）。
    /// </summary>
    /// <returns>按显示名排序的已安装插件摘要列表。</returns>
    public IReadOnlyList<PresetInstalledPlugin> GetInstalledPlugins()
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return [];

        var prof = this.runtime.GetProfileManager();

        return this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var list = new List<PresetInstalledPlugin>(currentCatalog.Installed.Count);

                foreach (var plugin in currentCatalog.Installed)
                {
                    var isWanted = prof?.GetWantStateFast(plugin.EffectiveWorkingPluginId) ?? plugin.IsWantedByAnyProfile;

                    list.Add
                    (
                        new PresetInstalledPlugin
                        (
                            plugin.EffectiveWorkingPluginId,
                            plugin.InternalName,
                            plugin.Manifest.Name,
                            plugin.Manifest.Author ?? string.Empty,
                            plugin.EffectiveVersion.ToString(),
                            plugin.IsLoaded,
                            isWanted,
                            plugin.IsDev
                        )
                    );
                }

                list.Sort((a, b) => StringComparer.CurrentCulture.Compare(a.DisplayName, b.DisplayName));
                return (IReadOnlyList<PresetInstalledPlugin>)list;
            }
        );
    }

    /// <summary>
    /// 导出指定合集的分享码字符串。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <returns>包含分享码的命令结果。</returns>
    public CommandResult<string> ExportShareCode(Guid presetGUID)
    {
        var prof = this.runtime.GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGUID) :
                          null;
        if (profile == null)
            return CommandResult<string>.Fail("未找到指定合集。");

        var shareCode = profile.Model.SerializeForShare();
        return string.IsNullOrEmpty(shareCode) ?
                   CommandResult<string>.Fail("无法导出此合集的分享码。") :
                   CommandResult<string>.Ok(shareCode);
    }

    /// <summary>
    /// 创建一个新的空白合集。
    /// </summary>
    /// <param name="name">可选合集名称。</param>
    /// <returns>包含新建合集 GUID 的命令结果。</returns>
    public CommandResult<Guid> CreateBlank(string? name = null)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult<Guid>.Fail("合集管理器尚未就绪。");

        var created = prof.AddNewProfile(name);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult<Guid>.Ok(created.Guid);
    }

    /// <summary>
    /// 根据当前期望启用的已安装插件创建合集快照。
    /// </summary>
    /// <param name="name">可选合集名称。</param>
    /// <returns>包含新建合集 GUID 的命令结果。</returns>
    public CommandResult<Guid> CreateFromCurrentlyEnabled(string? name = null)
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return CommandResult<Guid>.Fail("合集管理器尚未就绪。");

        var snapshot = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                List<(Guid WorkingPluginId, string? InternalName, bool IsEnabled)> list = [];

                foreach (var plugin in currentCatalog.Installed)
                {
                    if (prof.GetWantStateFast(plugin.EffectiveWorkingPluginId))
                        list.Add((plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, true));
                }

                return list;
            }
        );

        var created = prof.CreateProfileFromPlugins(name, snapshot);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult<Guid>.Ok(created.Guid);
    }

    /// <summary>
    /// 手动应用指定合集。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <param name="exclusive">是否以独占模式应用（禁用合集外的插件）。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult Apply(Guid presetGUID, bool exclusive = false)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult.Fail("合集管理器尚未就绪。");

        var profile = FindProfile(prof, presetGUID);
        if (profile == null)
            return CommandResult.Fail("未找到指定合集。");

        this.RunProfileMutation
        (
            prof,
            async manager =>
            {
                var applyResult = await manager.ApplyProfileAsync(profile, exclusive, "ApplyPreset").ConfigureAwait(false);

                if (applyResult.Failed > 0 || applyResult.Skipped > 0)
                {
                    InstallerRuntimeContext.NotifyUser
                    (
                        $"部分应用了合集“{profile.Name}”（成功{applyResult.Succeeded}，跳过{applyResult.Skipped}，失败{applyResult.Failed}）。",
                        "合集部分应用",
                        NotificationType.Warning
                    );
                }
                else if (applyResult.Succeeded > 0)
                {
                    InstallerRuntimeContext.NotifyUser
                    (
                        $"应用了合集“{profile.Name}”，变更了{applyResult.Succeeded}个插件。",
                        "应用合集",
                        NotificationType.Success
                    );
                }
                else
                {
                    InstallerRuntimeContext.NotifyUser
                    (
                        $"应用了合集“{profile.Name}”，相关插件均已处于目标状态。",
                        "应用合集",
                        NotificationType.Info
                    );
                }
            },
            "应用合集",
            "无法应用合集"
        );

        return CommandResult.Ok();
    }

    /// <summary>
    /// 停用指定合集声明的插件。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult Deactivate(Guid presetGUID)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult.Fail("合集管理器尚未就绪。");

        var profile = FindProfile(prof, presetGUID);
        if (profile == null)
            return CommandResult.Fail("未找到指定合集。");

        this.RunProfileMutation
        (
            prof,
            async manager =>
            {
                var applyResult = await manager.DeactivateProfileAsync(profile, "DeactivatePreset").ConfigureAwait(false);

                if (applyResult.Failed > 0 || applyResult.Skipped > 0)
                {
                    InstallerRuntimeContext.NotifyUser
                    (
                        $"部分停用了合集“{profile.Name}”（成功{applyResult.Succeeded}，跳过{applyResult.Skipped}，失败{applyResult.Failed}）。",
                        "合集部分停用",
                        NotificationType.Warning
                    );
                }
                else
                {
                    InstallerRuntimeContext.NotifyUser($"停用了合集“{profile.Name}”。", "停用合集", NotificationType.Info);
                }
            },
            "停用合集",
            "无法停用合集"
        );

        return CommandResult.Ok();
    }

    /// <summary>
    /// 为指定合集批量提交缺失插件的安装任务。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <param name="selectedPluginKeyByInternalName">可选的内部名到所选来源插件键映射。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult InstallMissingPlugins
    (
        Guid                                 presetGUID,
        IReadOnlyDictionary<string, string>? selectedPluginKeyByInternalName = null
    )
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return CommandResult.Fail("插件管理器尚未就绪。");

        if (pm.SafeMode)
            return CommandResult.Fail("安全模式下无法安装插件。");

        var selectedLookup = selectedPluginKeyByInternalName != null ?
                                 new Dictionary<string, string>(selectedPluginKeyByInternalName, StringComparer.OrdinalIgnoreCase) :
                                 null;

        var (preset, defaultUseTestingByKey) = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var foundPreset = BuildOverview(currentCatalog, prof, pm, this.runtime.Configuration)
                                  .Presets
                                  .FirstOrDefault(p => p.GUID == presetGUID);
                var testingMap = new Dictionary<string, bool>(StringComparer.Ordinal);

                if (foundPreset != null)
                {
                    foreach (var missing in foundPreset.MissingPlugins)
                    {
                        foreach (var candidate in missing.Candidates)
                        {
                            if (currentCatalog.AvailableByKey.TryGetValue(candidate.PluginKey, out var manifest))
                                testingMap[candidate.PluginKey] = PluginCapabilities.GetDefaultUseTesting(manifest, pm);
                        }
                    }
                }

                return (foundPreset, testingMap);
            }
        );

        if (preset == null)
            return CommandResult.Fail("未找到指定合集。");

        var submitted = 0;
        var skipped   = 0;

        foreach (var missing in preset.MissingPlugins)
        {
            if (missing.Candidates.Count == 0)
            {
                skipped++;
                continue;
            }

            MissingPluginCandidate? chosen = null;

            if (missing.Candidates.Count == 1)
            {
                if (selectedLookup != null && selectedLookup.TryGetValue(missing.InternalName, out var selectedKey))
                    chosen = missing.Candidates.FirstOrDefault(c => string.Equals(c.PluginKey, selectedKey, StringComparison.Ordinal));
                else
                    chosen = missing.Candidates[0];
            }
            else if (selectedLookup != null && selectedLookup.TryGetValue(missing.InternalName, out var selectedKey))
            {
                chosen = missing.Candidates.FirstOrDefault(c => string.Equals(c.PluginKey, selectedKey, StringComparison.Ordinal));
            }

            if (chosen == null)
            {
                skipped++;
                continue;
            }

            var useTesting = defaultUseTestingByKey.GetValueOrDefault(chosen.PluginKey);
            var cmd        = this.operations.SubmitInstall(chosen.RepoURL, missing.InternalName, useTesting);
            if (cmd.Success)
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

    /// <summary>
    /// 将插件加入或移出指定自定义合集。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="profileGUID">目标合集 GUID。</param>
    /// <param name="add">是否加入。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult TogglePluginMembership(string pluginKey, Guid profileGUID, bool add)
    {
        var prof   = this.runtime.GetProfileManager();
        var plugin = this.runtime.FindLocalPlugin(pluginKey);
        if (prof == null || plugin == null)
            return CommandResult.Fail("未找到指定插件或合集管理器尚未就绪。");

        var targetProfile = FindProfile(prof, profileGUID);
        if (targetProfile == null)
            return CommandResult.Fail("未找到指定合集。");

        var (installedIDs, _) = this.runtime.GetInstalledIDSetAndName(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName);
        if (add)
            targetProfile.AddOrUpdatePlugin(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, true, installedIDs);
        else
            targetProfile.RemovePlugin(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, installedIDs);

        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 将指定插件从所有自定义合集中移除。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult RemovePluginFromAllProfiles(string pluginKey)
    {
        var prof   = this.runtime.GetProfileManager();
        var plugin = this.runtime.FindLocalPlugin(pluginKey);
        if (prof == null || plugin == null)
            return CommandResult.Fail("未找到指定插件或合集管理器尚未就绪。");

        var (installedIDs, _) = this.runtime.GetInstalledIDSetAndName(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName);
        foreach (var profile in prof.Profiles)
            profile.RemovePlugin(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, installedIDs);

        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 设置指定合集的角色登录自动应用开关。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <param name="enabled">是否启用角色登录自动应用。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult SetCharacterAutoApply(Guid presetGUID, bool enabled)
    {
        var prof = this.runtime.GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGUID) :
                          null;
        if (prof == null || profile == null)
            return CommandResult.Fail("未找到指定合集。");

        profile.SetCharacterAutoApply(enabled);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 设置指定合集内某插件的目标启用状态（若尚未在合集中则自动添加）。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="enabled">在合集中的目标启用状态。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult SetPluginState(Guid presetGUID, Guid workingPluginID, string? internalName, bool enabled)
    {
        var prof = this.runtime.GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGUID) :
                          null;
        if (prof == null || profile == null)
            return CommandResult.Fail("未找到指定合集。");

        var (installedIDs, resolvedInternalName) = this.runtime.GetInstalledIDSetAndName(workingPluginID, internalName);
        profile.AddOrUpdatePlugin(workingPluginID, resolvedInternalName, enabled, installedIDs);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 从指定合集中移除插件（不触发全局运行态应用）。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="internalName">可选插件内部名称。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult RemovePlugin(Guid presetGUID, Guid workingPluginID, string? internalName = null)
    {
        var prof = this.runtime.GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGUID) :
                          null;
        if (prof == null || profile == null)
            return CommandResult.Fail("未找到指定合集。");

        var (installedIDs, resolvedInternalName) = this.runtime.GetInstalledIDSetAndName(workingPluginID, internalName);
        profile.RemovePlugin(workingPluginID, resolvedInternalName, installedIDs);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 删除指定自定义合集。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult Delete(Guid presetGUID)
    {
        var prof = this.runtime.GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGUID) :
                          null;
        if (prof == null || profile == null)
            return CommandResult.Fail("未找到指定合集。");

        prof.DeleteProfile(profile);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 重命名指定合集。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <param name="newName">新名称。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult Rename(Guid presetGUID, string newName)
    {
        var trimmed = newName?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
            return CommandResult.Fail("合集名称不能为空。");

        var prof = this.runtime.GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGUID) :
                          null;
        if (prof == null || profile == null)
            return CommandResult.Fail("未找到指定合集。");

        profile.Name = trimmed;
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 复制指定合集。
    /// </summary>
    /// <param name="presetGUID">源合集 GUID。</param>
    /// <returns>包含新合集 GUID 的命令结果。</returns>
    public CommandResult<Guid> Clone(Guid presetGUID)
    {
        var prof = this.runtime.GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGUID) :
                          null;
        if (prof == null || profile == null)
            return CommandResult<Guid>.Fail("未找到指定合集。");

        var cloned = prof.CloneProfile(profile);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult<Guid>.Ok(cloned.Guid);
    }

    /// <summary>
    /// 从序列化字符串导入合集。
    /// </summary>
    /// <param name="data">合集导出数据。</param>
    /// <returns>包含导入合集 GUID 的命令结果。</returns>
    public CommandResult<Guid> Import(string data)
    {
        var prof = this.runtime.GetProfileManager();
        if (prof == null)
            return CommandResult<Guid>.Fail("合集管理器尚未就绪。");

        var imported = prof.ImportProfile(data);
        if (imported == null)
            return CommandResult<Guid>.Fail("导入数据无效或不受支持。");

        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
        return CommandResult<Guid>.Ok(imported.Guid);
    }

    /// <summary>
    /// 向指定合集的角色限制列表添加角色。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <param name="characterName">角色名。</param>
    /// <param name="contentID">角色 ContentId。</param>
    /// <param name="serverName">服务器名。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult AddCharacter(Guid presetGUID, string characterName, ulong contentID, string serverName)
    {
        var prof = this.runtime.GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGUID) :
                          null;
        if (prof == null || profile == null)
            return CommandResult.Fail("未找到指定合集。");

        if (profile.AddEnabledCharacter(characterName, contentID, serverName))
            this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);

        return CommandResult.Ok();
    }

    /// <summary>
    /// 从指定合集的角色限制列表移除角色。
    /// </summary>
    /// <param name="presetGUID">目标合集 GUID。</param>
    /// <param name="contentID">角色 ContentId。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult RemoveCharacter(Guid presetGUID, ulong contentID)
    {
        var prof = this.runtime.GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGUID) :
                          null;
        if (prof == null || profile == null)
            return CommandResult.Fail("未找到指定合集。");

        if (profile.RemoveEnabledCharacter(contentID))
            this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);

        return CommandResult.Ok();
    }

    private static PresetOverview BuildOverview
    (
        PluginCatalog        catalog,
        ProfileManager       prof,
        PluginManager        pm,
        DalamudConfiguration config
    )
    {
        var     repoNames             = new RepoDisplayNames(config);
        var     player                = Service<PlayerState>.GetNullable();
        var     currentCID            = ProfileManager.FindApplicableContentIdFromGameState() ?? 0;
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

        var (installedByID, installedByInternalName) = ProfileManager.BuildInstalledLookups(catalog.Installed);

        var availableByInternalName = new Dictionary<string, List<RemotePluginManifest>>(StringComparer.OrdinalIgnoreCase);

        foreach (var manifest in catalog.Available)
        {
            if (!availableByInternalName.TryGetValue(manifest.InternalName, out var list))
            {
                list                                           = [];
                availableByInternalName[manifest.InternalName] = list;
            }

            list.Add(manifest);
        }

        var presets = new List<PresetItem>();

        foreach (var profile in prof.Profiles)
        {
            var autoApplyForCharacters = profile.EnableForCharacters;
            var enabledCharacters = profile.GetEnabledCharactersSnapshot()
                                           .Select
                                           (c => (c.ContentId, string.IsNullOrWhiteSpace(c.ServerName) ?
                                                                   c.DisplayName :
                                                                   $"{c.DisplayName}@{c.ServerName}")
                                           )
                                           .ToList();

            var rawEntries            = profile.Plugins.ToList();
            var pluginItems           = new List<PresetPluginItem>(rawEntries.Count);
            var missingItems          = new List<MissingPresetPlugin>();
            var declaredEnabledCount  = 0;
            var installedCount        = 0;
            var installedEnabledCount = 0;
            var matchingCount         = 0;
            var matchingRunningCount  = 0;
            var pendingRunningCount   = 0;

            foreach (var entry in rawEntries)
            {
                if (entry.IsEnabled)
                    declaredEnabledCount++;

                var local       = ProfileManager.ResolveInstalledPlugin(entry, installedByID, installedByInternalName);
                var isInstalled = local != null;
                var isLoaded    = local?.IsLoaded ?? false;
                var isWanted    = local != null && prof.GetWantStateFast(local.EffectiveWorkingPluginId);

                if (isInstalled)
                {
                    installedCount++;

                    if (entry.IsEnabled)
                    {
                        installedEnabledCount++;

                        if (isLoaded)
                        {
                            matchingRunningCount++;
                            matchingCount++;
                        }
                        else if (isWanted)
                        {
                            pendingRunningCount++;
                        }
                    }
                    else if (!isLoaded && !isWanted)
                    {
                        matchingCount++;
                    }
                }

                List<RemotePluginManifest>? matchingRemotes = null;
                if (!string.IsNullOrEmpty(entry.InternalName))
                    availableByInternalName.TryGetValue(entry.InternalName, out matchingRemotes);

                var displayName = local?.Manifest.Name ?? matchingRemotes?.FirstOrDefault()?.Name ?? entry.InternalName;

                pluginItems.Add
                (
                    new PresetPluginItem
                    (
                        local?.EffectiveWorkingPluginId ?? entry.WorkingPluginId,
                        entry.InternalName,
                        displayName,
                        entry.IsEnabled,
                        isInstalled,
                        isLoaded,
                        isWanted
                    )
                );

                if (!isInstalled && entry.IsEnabled)
                {
                    var candidates = new List<MissingPluginCandidate>();

                    if (matchingRemotes != null)
                    {
                        foreach (var m in matchingRemotes)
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
                    }

                    missingItems.Add(new MissingPresetPlugin(entry.WorkingPluginId, entry.InternalName, entry.IsEnabled, candidates));
                }
            }

            presets.Add
            (
                new PresetItem
                (
                    profile.Guid,
                    profile.Name,
                    autoApplyForCharacters,
                    enabledCharacters,
                    pluginItems.Count,
                    declaredEnabledCount,
                    installedCount,
                    installedEnabledCount,
                    matchingCount,
                    matchingRunningCount,
                    pendingRunningCount,
                    missingItems.Count,
                    pluginItems,
                    missingItems
                )
            );
        }

        return new PresetOverview(presets, prof.IsBusy, currentCID, currentCharName, currentCharServerName);
    }

    private static Profile? FindProfile(ProfileManager prof, Guid profileGUID) =>
        prof.Profiles.FirstOrDefault(p => p.Guid == profileGUID);

    private void RunProfileMutation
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
