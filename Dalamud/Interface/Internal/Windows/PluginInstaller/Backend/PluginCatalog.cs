using System.Collections.Generic;

using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
/// 标识插件来源（仓库地址与内部名称）的组合键。
/// </summary>
/// <param name="RepoUrl">仓库地址。</param>
/// <param name="InternalName">插件内部名称。</param>
internal readonly record struct PluginSourceKey(string RepoUrl, string InternalName)
{
    /// <summary>
    /// 忽略 <see cref="RepoUrl"/> 大小写、<see cref="InternalName"/> 区分大小写的比较器。
    /// </summary>
    public static IEqualityComparer<PluginSourceKey> Comparer { get; } = new SourceKeyComparer();

    private sealed class SourceKeyComparer : IEqualityComparer<PluginSourceKey>
    {
        public bool Equals(PluginSourceKey x, PluginSourceKey y) =>
            StringComparer.OrdinalIgnoreCase.Equals(x.RepoUrl, y.RepoUrl) &&
            StringComparer.Ordinal.Equals(x.InternalName, y.InternalName);

        public int GetHashCode(PluginSourceKey obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.RepoUrl ?? string.Empty),
                StringComparer.Ordinal.GetHashCode(obj.InternalName ?? string.Empty));
    }
}

/// <summary>
/// 集中封装单份插件目录数据及其关联索引（构建完成后只读使用）。
/// </summary>
internal sealed class PluginCatalog
{
    /// <summary>
    /// 空目录实例。
    /// </summary>
    public static PluginCatalog Empty { get; } = new()
    {
        Installed = [],
        Available = [],
        Updatable = [],
        Repos = [],
        InstalledByKey = new Dictionary<string, LocalPlugin>(StringComparer.Ordinal),
        AvailableByKey = new Dictionary<string, RemotePluginManifest>(StringComparer.Ordinal),
        InstalledBySource = new Dictionary<PluginSourceKey, LocalPlugin>(PluginSourceKey.Comparer),
        AvailableBySource = new Dictionary<PluginSourceKey, RemotePluginManifest>(PluginSourceKey.Comparer),
        UpdatesByPlugin = new Dictionary<LocalPlugin, AvailablePluginUpdate>(),
        RepoByUrl = new Dictionary<string, PluginRepository>(StringComparer.OrdinalIgnoreCase),
    };

    public required IReadOnlyList<LocalPlugin> Installed { get; init; }

    public required IReadOnlyList<RemotePluginManifest> Available { get; init; }

    public required IReadOnlyList<AvailablePluginUpdate> Updatable { get; init; }

    public required IReadOnlyList<PluginRepository> Repos { get; init; }

    public required IReadOnlyDictionary<string, LocalPlugin> InstalledByKey { get; init; }

    public required IReadOnlyDictionary<string, RemotePluginManifest> AvailableByKey { get; init; }

    public required IReadOnlyDictionary<PluginSourceKey, LocalPlugin> InstalledBySource { get; init; }

    public required IReadOnlyDictionary<PluginSourceKey, RemotePluginManifest> AvailableBySource { get; init; }

    public required IReadOnlyDictionary<LocalPlugin, AvailablePluginUpdate> UpdatesByPlugin { get; init; }

    public required IReadOnlyDictionary<string, PluginRepository> RepoByUrl { get; init; }

    /// <summary>
    /// 判断已安装插件是否处于不受支持状态。
    /// </summary>
    /// <param name="plugin">本地插件实例。</param>
    /// <returns>不受支持时返回 <see langword="true"/>。</returns>
    public static bool IsInstalledPluginUnsupported(LocalPlugin plugin) =>
        plugin.IsOutdated || plugin.IsBanned || plugin.IsOrphaned || plugin.IsDecommissioned;

    /// <summary>
    /// 从当前运行时状态一次性构建纯插件目录及所有关联索引。
    /// </summary>
    /// <param name="pm">插件管理器。</param>
    /// <returns>新构建的目录实例。</returns>
    public static PluginCatalog Build(PluginManager pm)
    {
        ArgumentNullException.ThrowIfNull(pm);

        List<LocalPlugin> installed;
        List<RemotePluginManifest> available;
        List<AvailablePluginUpdate> updatable;
        List<PluginRepository> repos;

        using (pm.GetSyncScope())
        {
            installed = [.. pm.InstalledPlugins];
            available = [.. pm.AvailablePlugins];
            updatable = [.. pm.UpdatablePlugins];
            repos = [.. pm.Repos];
        }

        var installedByKey = new Dictionary<string, LocalPlugin>(installed.Count, StringComparer.Ordinal);
        var availableByKey = new Dictionary<string, RemotePluginManifest>(available.Count, StringComparer.Ordinal);
        var installedBySource = new Dictionary<PluginSourceKey, LocalPlugin>(installed.Count, PluginSourceKey.Comparer);
        var availableBySource = new Dictionary<PluginSourceKey, RemotePluginManifest>(available.Count, PluginSourceKey.Comparer);
        var updatesByPlugin = new Dictionary<LocalPlugin, AvailablePluginUpdate>(updatable.Count);
        var repoByUrl = new Dictionary<string, PluginRepository>(repos.Count, StringComparer.OrdinalIgnoreCase);

        foreach (var repo in repos)
        {
            repoByUrl.TryAdd(repo.PluginMasterUrl, repo);
        }

        foreach (var manifest in available)
        {
            var source = manifest.SourceRepo.PluginMasterUrl;
            var sourceKey = new PluginSourceKey(source, manifest.InternalName);
            var remoteKey = PluginOperationKeys.GetRemotePluginKey(source, manifest.InternalName);
            var isCurrentApi = manifest.DalamudApiLevel == PluginManager.DalamudApiLevel ||
                               manifest.TestingDalamudApiLevel == PluginManager.DalamudApiLevel;

            if (!availableBySource.TryGetValue(sourceKey, out var existingBySource) ||
                (isCurrentApi &&
                 existingBySource.DalamudApiLevel != PluginManager.DalamudApiLevel &&
                 existingBySource.TestingDalamudApiLevel != PluginManager.DalamudApiLevel))
            {
                availableBySource[sourceKey] = manifest;
            }

            if (!availableByKey.TryGetValue(remoteKey, out var existingByKey) ||
                (isCurrentApi &&
                 existingByKey.DalamudApiLevel != PluginManager.DalamudApiLevel &&
                 existingByKey.TestingDalamudApiLevel != PluginManager.DalamudApiLevel))
            {
                availableByKey[remoteKey] = manifest;
            }
        }

        foreach (var plugin in installed)
        {
            installedByKey.TryAdd(PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId), plugin);
            if (!plugin.IsDev)
                installedBySource.TryAdd(new PluginSourceKey(plugin.Manifest.InstalledFromUrl, plugin.InternalName), plugin);
        }

        foreach (var update in updatable)
        {
            updatesByPlugin.TryAdd(update.InstalledPlugin, update);
        }

        return new PluginCatalog
        {
            Installed = installed,
            Available = available,
            Updatable = updatable,
            Repos = repos,
            InstalledByKey = installedByKey,
            AvailableByKey = availableByKey,
            InstalledBySource = installedBySource,
            AvailableBySource = availableBySource,
            UpdatesByPlugin = updatesByPlugin,
            RepoByUrl = repoByUrl,
        };
    }

    /// <summary>
    /// 查找已安装插件对应的远程清单；开发版插件返回 <see langword="null"/>。
    /// </summary>
    /// <param name="plugin">本地插件实例。</param>
    /// <returns>对应的远程清单。</returns>
    public RemotePluginManifest? FindAvailableManifest(LocalPlugin plugin)
    {
        if (plugin.IsDev)
            return null;

        return this.AvailableBySource.GetValueOrDefault(new PluginSourceKey(plugin.Manifest.InstalledFromUrl, plugin.InternalName));
    }

    /// <summary>
    /// 按插件键查找用于发送反馈的远程清单。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>对应的远程清单。</returns>
    public RemotePluginManifest? FindRemoteManifestForFeedback(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        if (this.InstalledByKey.TryGetValue(pluginKey, out var installed))
            return this.FindAvailableManifest(installed);

        return this.AvailableByKey.GetValueOrDefault(pluginKey);
    }

    /// <summary>
    /// 按插件键解析内部名称。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>插件内部名称；未找到时返回 <see langword="null"/>。</returns>
    public string? ResolveInternalName(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        if (this.InstalledByKey.TryGetValue(pluginKey, out var installed))
            return installed.InternalName;

        if (this.AvailableByKey.TryGetValue(pluginKey, out var remote))
            return remote.InternalName;

        return null;
    }

    /// <summary>
    /// 判断指定仓库当前是否正在刷新。
    /// </summary>
    /// <param name="repoUrl">仓库地址。</param>
    /// <returns>正在刷新时返回 <see langword="true"/>。</returns>
    public bool IsRepoRefreshing(string repoUrl)
    {
        if (string.IsNullOrEmpty(repoUrl))
            return false;

        return this.RepoByUrl.TryGetValue(repoUrl, out var repo) &&
               repo.State == PluginRepositoryState.InProgress;
    }

    /// <summary>
    /// 在目录变更后将已安装成功的远程选中键迁移为对应的已安装插件键，避免选中丢失。
    /// </summary>
    /// <param name="currentSelectedKey">当前选中的插件键。</param>
    /// <returns>迁移后的插件键。</returns>
    public string? ResolvePluginKeyAfterCatalogChange(string? currentSelectedKey)
    {
        if (string.IsNullOrEmpty(currentSelectedKey) ||
            !currentSelectedKey.StartsWith("remote:", StringComparison.Ordinal))
        {
            return currentSelectedKey;
        }

        var payload = currentSelectedKey.AsSpan("remote:".Length);
        var separatorIdx = payload.IndexOf('|');
        if (separatorIdx <= 0 || separatorIdx >= payload.Length - 1)
            return currentSelectedKey;

        var repoUrl = payload[..separatorIdx].ToString();
        var internalName = payload[(separatorIdx + 1)..].ToString();

        if (this.InstalledBySource.TryGetValue(new PluginSourceKey(repoUrl, internalName), out var installed))
            return PluginOperationKeys.GetInstalledPluginKey(installed.EffectiveWorkingPluginId);

        return currentSelectedKey;
    }
}
