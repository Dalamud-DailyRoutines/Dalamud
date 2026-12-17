using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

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

    public void MutateRepo(string action, string url, bool? isEnabled)
    {
        var trimmed = url.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            return;

        if (string.Equals(action, "add", StringComparison.Ordinal) && !WebUIBridgeJson.IsSafeHttpUrl(trimmed))
            return;

        this.framework.RunOnTick(() =>
        {
            switch (action)
            {
                case "add":
                    if (this.configuration.RepoList.Any(
                            r => string.Equals(r.Url, trimmed, StringComparison.OrdinalIgnoreCase)))
                        return;
                    this.configuration.RepoList.Add(new PluginRepoSettings { Url = trimmed, IsEnabled = true });
                    break;
                case "remove":
                    this.configuration.RepoList.RemoveAll(
                        r => string.Equals(r.Url, trimmed, StringComparison.OrdinalIgnoreCase));
                    break;
                case "toggle" when isEnabled.HasValue:
                    var target = this.configuration.RepoList.FirstOrDefault(
                        r => string.Equals(r.Url, trimmed, StringComparison.OrdinalIgnoreCase));
                    if (target is null)
                        return;
                    target.IsEnabled = isEnabled.Value;
                    break;
                case "retry":
                    var pm = Service<PluginManager>.GetNullable();
                    var existing = pm?.Repos?.FirstOrDefault(
                        r => string.Equals(r.PluginMasterUrl, trimmed, StringComparison.OrdinalIgnoreCase));
                    if (pm is not null && existing is not null && existing.IsEnabled)
                    {
                        _ = pm.ReloadRepoAsync(existing);
                        this.onChanged();
                        return;
                    }

                    break;
                default:
                    return;
            }

            this.configuration.QueueSave();
            _ = Service<PluginManager>.GetNullable()?.SetPluginReposFromConfigAsync(true);
            this.onChanged();
        });
    }

    public void MutateDevLocation(string action, string path, bool? isEnabled)
    {
        var trimmed = path.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            return;

        this.framework.RunOnTick(() =>
        {
            switch (action)
            {
                case "add":
                    if (!File.Exists(trimmed) && !Directory.Exists(trimmed))
                        return;
                    if (this.configuration.DevPluginLoadLocations.Any(
                            d => string.Equals(d.Path, trimmed, StringComparison.OrdinalIgnoreCase)))
                        return;
                    this.configuration.DevPluginLoadLocations.Add(
                        new DevPluginLocationSettings { Path = trimmed, IsEnabled = true });
                    break;
                case "remove":
                    this.configuration.DevPluginLoadLocations.RemoveAll(
                        d => string.Equals(d.Path, trimmed, StringComparison.OrdinalIgnoreCase));
                    break;
                case "toggle" when isEnabled.HasValue:
                    var target = this.configuration.DevPluginLoadLocations.FirstOrDefault(
                        d => string.Equals(d.Path, trimmed, StringComparison.OrdinalIgnoreCase));
                    if (target is null)
                        return;
                    target.IsEnabled = isEnabled.Value;
                    break;
                default:
                    return;
            }

            this.configuration.QueueSave();
            _ = Service<PluginManager>.GetNullable()?.ScanDevPluginsAsync();
            this.onChanged();
        });
    }
}
