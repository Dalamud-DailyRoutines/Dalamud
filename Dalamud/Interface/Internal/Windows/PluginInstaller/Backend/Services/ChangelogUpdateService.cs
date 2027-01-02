using System.Collections.Generic;
using System.Threading.Tasks;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Support;
using Dalamud.Utility;
using Dalamud.Utility.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;

/// <summary>
///     更新日志查询与 Dalamud 版本检查服务。
/// </summary>
internal sealed class ChangelogUpdateService
{
    private static readonly ModuleLog Log = ModuleLog.Create<ChangelogUpdateService>();

    private readonly InstallerRuntimeContext runtime;

    private bool dalamudUpdateCheckStarted;
    private bool changelogLoadingStarted;

    /// <summary>
    ///     Initializes a new instance of the <see cref="ChangelogUpdateService" /> class.
    /// </summary>
    /// <param name="runtime">共享运行时上下文。</param>
    public ChangelogUpdateService(InstallerRuntimeContext runtime) =>
        this.runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));

    /// <summary>
    ///     Gets 当前跟踪分支发现的新版 Dalamud 版本号。
    /// </summary>
    public string? StaleDalamudNewVersion => runtime.StaleDalamudNewVersion;

    /// <summary>
    ///     查询更新日志条目。
    /// </summary>
    /// <param name="includeDalamud">是否包含 Dalamud 日志。</param>
    /// <param name="includePlugins">是否包含插件日志。</param>
    /// <param name="searchText">按标题模糊过滤的关键词。</param>
    /// <returns>按时间倒序排列的更新日志列表。</returns>
    public IReadOnlyList<ChangelogEntry> QueryChangelogs(bool includeDalamud, bool includePlugins, string searchText)
    {
        if (!includeDalamud && !includePlugins)
            return [];

        var entries        = new List<ChangelogEntry>();
        var seenPluginKeys = new HashSet<string>(StringComparer.Ordinal);
        var hasSearch      = !string.IsNullOrWhiteSpace(searchText);
        var matcher = new FuzzyMatcher
        (
            hasSearch ?
                searchText.ToLowerInvariant() :
                string.Empty,
            MatchMode.FuzzyParts
        );

        var                      pm                 = runtime.GetPluginManager();
        DalamudChangelogManager? changelogMgrToLoad = null;

        var (catalogSnapshot, managedEntries) = runtime.WithLock
        (() =>
            {
                var (snapshot, manager) = runtime.GetCatalogAndChangelogManager(pm);
                var logs = manager?.Changelogs;

                if (logs == null && manager != null && !changelogLoadingStarted)
                {
                    changelogLoadingStarted = true;
                    changelogMgrToLoad      = manager;
                }

                return (snapshot, logs);
            }
        );

        if (changelogMgrToLoad != null)
        {
            _ = Task.Run
            (async () =>
                {
                    try
                    {
                        await changelogMgrToLoad.ReloadChangelogAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        Log.Error(ex, "加载更新日志失败");
                    }
                    finally
                    {
                        runtime.NotifyStateChanged(InstallerStateChangeKind.Changelogs);
                    }
                }
            );
        }

        if (managedEntries != null)
        {
            foreach (var entry in managedEntries)
            {
                switch (entry)
                {
                    case DalamudChangelogEntry when includeDalamud:
                        entries.Add
                        (
                            new ChangelogEntry
                            (
                                true,
                                null,
                                entry.Title,
                                entry.Version,
                                entry.Author,
                                entry.Text,
                                NormalizeUTC(entry.Date)
                            )
                        );
                        break;
                    case PluginChangelogEntry pluginLog when includePlugins:
                        var plugin    = pluginLog.Plugin;
                        var pluginKey = PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId);
                        seenPluginKeys.Add(pluginKey);
                        var remote = catalogSnapshot.FindAvailableManifest(plugin);
                        entries.Add
                        (
                            new ChangelogEntry
                            (
                                false,
                                pluginKey,
                                pluginLog.Title,
                                pluginLog.Version,
                                pluginLog.Author,
                                pluginLog.Text,
                                NormalizeUTC(pluginLog.Date),
                                plugin.InternalName,
                                remote?.IconUrl              ?? plugin.Manifest.IconUrl,
                                plugin.Manifest.Dip17Channel ?? remote?.Dip17Channel,
                                plugin.IsDev ?
                                    plugin.DllFile.DirectoryName :
                                    null
                            )
                        );
                        break;
                }
            }
        }

        if (includePlugins)
        {
            foreach (var plugin in catalogSnapshot.Installed)
            {
                var pluginKey = PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId);
                if (seenPluginKeys.Contains(pluginKey))
                    continue;

                var remote = catalogSnapshot.FindAvailableManifest(plugin);
                var changelogText = plugin.IsTesting ?
                                        remote?.TestingChangelog  ?? plugin.Manifest.Changelog :
                                        plugin.Manifest.Changelog ?? remote?.Changelog;

                if (changelogText.IsNullOrWhitespace())
                    continue;

                var lastUpdate = plugin.Manifest.LastUpdate > 0 ?
                                     plugin.Manifest.LastUpdate :
                                     remote?.LastUpdate ?? 0;

                entries.Add
                (
                    new ChangelogEntry
                    (
                        false,
                        pluginKey,
                        plugin.Manifest.Name,
                        plugin.EffectiveVersion.ToString(),
                        plugin.Manifest.Author,
                        changelogText,
                        SafeUnixTimeSecondsToUTC(lastUpdate),
                        plugin.InternalName,
                        remote?.IconUrl              ?? plugin.Manifest.IconUrl,
                        plugin.Manifest.Dip17Channel ?? remote?.Dip17Channel,
                        plugin.IsDev ?
                            plugin.DllFile.DirectoryName :
                            null
                    )
                );
            }
        }

        entries.Sort((a, b) => Nullable.Compare(b.DateUTC, a.DateUTC));
        if (!hasSearch)
            return entries;

        var filtered = new List<ChangelogEntry>(entries.Count);

        foreach (var dto in entries)
        {
            if (matcher.Matches(dto.Title.ToLowerInvariant()) > 0)
                filtered.Add(dto);
        }

        return filtered;
    }

    /// <summary>
    ///     检查当前跟踪分支上是否存在较新的 Dalamud 版本（仅查询一次）。
    /// </summary>
    public void CheckDalamudUpdateAsync()
    {
        var shouldStart = runtime.WithLock
        (() =>
            {
                if (dalamudUpdateCheckStarted || runtime.StaleDalamudNewVersion != null)
                    return false;

                dalamudUpdateCheckStarted = true;
                return true;
            }
        );

        if (!shouldStart)
            return;

        if (Versioning.GetActiveTrack().IsNullOrEmpty())
            return;

        var releases = Service<DalamudReleases>.GetNullable();
        if (releases == null)
            return;

        _ = releases.GetVersionForCurrentTrack().ContinueWith
        (t =>
            {
                if (!t.IsCompletedSuccessfully)
                {
                    runtime.WithLock
                    (() =>
                        {
                            dalamudUpdateCheckStarted = false;
                        }
                    );
                    return;
                }

                var versionInfo = t.Result;
                if (versionInfo.AssemblyVersion != Versioning.GetScmVersion())
                    runtime.SetStaleDalamudNewVersion(versionInfo.AssemblyVersion);
            }
        );
    }

    private static DateTime? NormalizeUTC(DateTime dateTime)
    {
        var utc = dateTime.Kind == DateTimeKind.Utc ?
                      dateTime :
                      DateTime.SpecifyKind(dateTime, DateTimeKind.Utc);
        return utc <= DateTime.UnixEpoch ?
                   null :
                   utc;
    }

    private static DateTime? SafeUnixTimeSecondsToUTC(long unixSeconds)
    {
        if (unixSeconds <= 0)
            return null;

        try
        {
            return DateTimeOffset.FromUnixTimeSeconds(unixSeconds).UtcDateTime;
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}
