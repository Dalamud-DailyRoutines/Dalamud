using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Dalamud.Plugin.Internal.Types.Manifest;

using Dalamud.Configuration;
using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Manages third-party repository configuration and dev plugin load locations for the unified Hub window.
/// </summary>
internal sealed class HubRepoSettingsService
{
    private readonly DalamudConfiguration configuration;
    private readonly Framework            framework;
    private readonly Action               onChanged;

    public HubRepoSettingsService(DalamudConfiguration configuration, Framework framework, Action onChanged)
    {
        this.configuration = configuration;
        this.framework     = framework;
        this.onChanged     = onChanged;
    }

    public HubContracts.PluginRepoDto[] BuildRepoDtos()
    {
        var pluginManager = Service<PluginManager>.GetNullable();
        Dictionary<string, PluginRepository>?             repoMap         = null;
        Dictionary<string, (int Installed, int Enabled)>? installedByRepo = null;

        if (pluginManager is not null)
        {
            using (pluginManager.GetSyncScope())
            {
                repoMap = pluginManager.Repos
                                       .GroupBy(pr => pr.PluginMasterUrl.Trim(), StringComparer.OrdinalIgnoreCase)
                                       .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

                installedByRepo = new Dictionary<string, (int Installed, int Enabled)>(
                    StringComparer.OrdinalIgnoreCase);
                foreach (var p in pluginManager.InstalledPlugins)
                {
                    if (p.IsDev)
                        continue;

                    var repoUrl = p.Manifest?.InstalledFromUrl?.Trim();
                    if (string.IsNullOrEmpty(repoUrl))
                        continue;

                    installedByRepo.TryGetValue(repoUrl, out var cur);
                    installedByRepo[repoUrl] = (cur.Installed + 1, cur.Enabled + (p.IsLoaded ? 1 : 0));
                }
            }
        }

        return this.configuration.RepoList
                   .Select(r =>
                   {
                       var urlKey = r.Url.Trim();
                       PluginRepository? matchedRepo = null;
                       repoMap?.TryGetValue(urlKey, out matchedRepo);
                       (int Installed, int Enabled) counts = default;
                       installedByRepo?.TryGetValue(urlKey, out counts);

                       var state     = !r.IsEnabled ? "Disabled" : matchedRepo?.State.ToString() ?? "Unknown";
                       var isCustom  = !string.Equals(
                           r.Url,
                           PluginRepository.DEFAULT_SOIL_REPO_URL,
                           StringComparison.OrdinalIgnoreCase);
                       var totalCount = r.IsEnabled ? matchedRepo?.PluginMaster.Count ?? 0 : 0;

                       return new HubContracts.PluginRepoDto(
                           r.Url,
                           r.IsEnabled,
                           isCustom,
                           state,
                           counts.Enabled,
                           counts.Installed,
                           totalCount);
                   })
                   .ToArray();
    }

    public Task<string?> MutateRepo(string action, string url, bool? isEnabled, string? replacement) =>
        this.framework.RunOnTick<string?>(() =>
        {
            var repos = this.configuration.RepoList;
            var trimmed = url.Trim();
            var target = repos.FirstOrDefault(r => Same(r.Url, trimmed));
            switch (action)
            {
                case "presets":
                    var seen = new HashSet<string>(repos.Select(r => r.Url.Trim()), StringComparer.OrdinalIgnoreCase);
                    var missing = PluginRepository.PresetRepos.Where(seen.Add).ToArray();
                    if (missing.Length == 0)
                        return null;
                    foreach (var preset in missing)
                        repos.Add(new PluginRepoSettings { Url = preset, IsEnabled = true });
                    break;
                case "add":
                case "edit" when target != null && !Same(trimmed, PluginRepository.DEFAULT_SOIL_REPO_URL):
                    var next = action == "add" ? trimmed : replacement?.Trim() ?? string.Empty;
                    if (!WebUIBridgeJson.IsSafeHttpUrl(next))
                        return "请输入有效的 HTTP 或 HTTPS 仓库地址。";
                    if (repos.Any(r => Same(r.Url, next) && (action == "add" || r != target)))
                        return "该仓库地址已存在。";
                    if (action == "add")
                        repos.Add(new PluginRepoSettings { Url = next, IsEnabled = true });
                    else
                        target!.Url = next;
                    break;
                case "remove" when target != null && !Same(trimmed, PluginRepository.DEFAULT_SOIL_REPO_URL):
                    repos.Remove(target);
                    break;
                case "toggle" when target != null && isEnabled.HasValue:
                    target.IsEnabled = isEnabled.Value;
                    break;
                case "retry":
                    var pm = Service<PluginManager>.GetNullable();
                    var existing = pm?.Repos?.FirstOrDefault(r => Same(r.PluginMasterUrl, trimmed));
                    if (pm is not null && existing is { IsEnabled: true })
                    {
                        _ = pm.ReloadRepoAsync(existing);
                        this.onChanged();
                        return null;
                    }

                    break;
                default:
                    return "无法修改该仓库。";
            }

            this.configuration.QueueSave();
            _ = Service<PluginManager>.GetNullable()?.SetPluginReposFromConfigAsync(true);
            this.onChanged();
            return null;
        });

    public async Task<string?> MutateDevLocation(string action, string path, bool? isEnabled, string? replacement)
    {
        var next = (action == "edit" ? replacement : path)?.Trim() ?? string.Empty;
        if (action is "add" or "edit" || (action == "toggle" && isEnabled == true))
        {
            // File and manifest I/O must not block the game thread.
            var error = await Task.Run(() => ValidateDevPlugin(next)).ConfigureAwait(false);
            if (error != null)
                return error;

            next = Path.GetFullPath(next);
        }

        return await this.framework.RunOnTick<string?>(() =>
        {
            var locations = this.configuration.DevPluginLoadLocations;
            var target = locations.FirstOrDefault(d => Same(d.Path, path));
            switch (action)
            {
                case "add":
                case "edit" when target != null:
                    if (locations.Any(d => Same(d.Path, next) && (action == "add" || d != target)))
                        return "该插件路径已存在。";
                    if (action == "add")
                        locations.Add(new DevPluginLocationSettings { Path = next, IsEnabled = true });
                    else
                        target!.Path = next;
                    break;
                case "remove" when target != null:
                    locations.Remove(target);
                    break;
                case "toggle" when target != null && isEnabled.HasValue:
                    target.IsEnabled = isEnabled.Value;
                    break;
                default:
                    return "找不到该开发插件路径。";
            }

            this.configuration.QueueSave();
            _ = Service<PluginManager>.GetNullable()?.ScanDevPluginsAsync();
            this.onChanged();
            return null;
        }).ConfigureAwait(false);
    }

    internal static string? ValidateDevPlugin(string path)
    {
        if (!Path.IsPathFullyQualified(path) || !string.Equals(Path.GetExtension(path), ".dll", StringComparison.OrdinalIgnoreCase))
            return "请选择本地插件 DLL 文件，不能使用目录或相对路径。";

        if (!File.Exists(path))
            return "找不到插件 DLL 文件。";

        try
        {
            var manifest = LocalPluginManifest.GetManifestFile(new FileInfo(path));
            if (!manifest.Exists)
                return "缺少与 DLL 同名的插件 JSON 清单。";
            if (LocalPluginManifest.Load(manifest) == null)
                return "插件清单为空。";
            _ = System.Reflection.AssemblyName.GetAssemblyName(path);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Newtonsoft.Json.JsonException or BadImageFormatException)
        {
            return "无法读取插件 DLL 或 JSON 清单，请检查文件格式和访问权限。";
        }
    }

    private static bool Same(string a, string b) => string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);
}
