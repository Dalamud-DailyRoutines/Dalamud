using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Logging.Internal;
using Dalamud.Networking.Http;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Utility;
using Dalamud.Utility.Internal;
using Dalamud.Utility.JSON;

namespace Dalamud.Plugin.Internal.Types;

/// <summary>
///     表示单个插件仓库
/// </summary>
internal class PluginRepository
{
    public const string DEFAULT_SOIL_REPO_URL = "https://raw.githubusercontent.com/Dalamud-DailyRoutines/PluginDistD17/main/pluginmaster.json";

    // 非法旧主库地址
    internal static readonly IReadOnlyList<string> InvalidLegacyMainRepos =
    [
        "https://aonyx.ffxiv.wang/Plugin/PluginMaster"
    ];

    // 预置插件仓库
    public static readonly IReadOnlyList<string> PresetRepos =
    [
        // Daily Routines (原国服主库)
        DEFAULT_SOIL_REPO_URL,
        // AtmoOmen
        "https://plugins.atmoomen.top/pluginmaster.json",
        // Nyy
        "https://gp.xuolu.com/love.json",
        // Siren
        "https://raw.githubusercontent.com/extrant/DalamudPlugins/main/pluginmaster.json",
        // MeowZWR
        "https://plogon.meowrs.com/cn",
        "https://plogon.meowrs.com/pants",
        // 大刺猬
        "https://raw.githubusercontent.com/RedAsteroid/DalamudPlugins/main/pluginmaster.json",
        // 逆光喵
        "https://raw.githubusercontent.com/NiGuangOwO/DalamudPlugins/main/pluginmaster.json",
        // Karlin
        "https://raw.githubusercontent.com/Karlin-Z/DalamudPlugins/refs/heads/main/pluginmaster.json",
        // 小戴
        "https://raw.githubusercontent.com/BlackCleaverLoli/MissFisher/refs/heads/main/MissFisher.json",
        // Nukoooo
        "https://github.com/Nukoooo/DalamudPlugins/raw/dev/pluginmaster.json",
        // FirstMelody
        "https://raw.githubusercontent.com/FirstMelody/DalamudPlugins/main/pluginmaster.json"
    ];

    private const int HTTP_REQUEST_TIMEOUT_SECONDS = 15;

    private static readonly ModuleLog Log = ModuleLog.Create<PluginRepository>();

    private readonly HttpClient httpClient;
    private readonly Lock       reloadLock = new();

    private Task? activeReloadTask;

    /// <summary>
    ///     创建插件仓库实例
    /// </summary>
    /// <param name="happyHttpClient">HTTP客户端实例</param>
    /// <param name="pluginMasterUrl">插件主文件地址</param>
    /// <param name="isEnabled">仓库是否启用</param>
    public PluginRepository(HappyHttpClient happyHttpClient, string pluginMasterUrl, bool isEnabled)
    {
        this.httpClient = happyHttpClient.SharedHttpClient;

        PluginMasterUrl = pluginMasterUrl;
        IsEnabled       = isEnabled;
    }

    /// <summary>
    ///     插件主文件地址
    /// </summary>
    public string PluginMasterUrl { get; }

    /// <summary>
    ///     仓库是否启用
    /// </summary>
    public bool IsEnabled { get; }

    /// <summary>
    ///     可用插件列表
    /// </summary>
    public ReadOnlyCollection<RemotePluginManifest> PluginMaster { get; private set; } = new List<RemotePluginManifest>().AsReadOnly();

    /// <summary>
    ///     仓库初始化状态
    /// </summary>
    public PluginRepositoryState State { get; private set; }

    /// <summary>
    /// Gets the time of the last successful repository refresh.
    /// </summary>
    public DateTimeOffset? LastSuccessfulRefresh { get; private set; }

    /// <summary>
    /// Gets the time the last repository refresh was started, regardless of its outcome.
    /// </summary>
    public DateTimeOffset? LastRefreshAttempt { get; private set; }

    /// <summary>
    /// Gets the last refresh error message, if any.
    /// </summary>
    public string? LastError { get; private set; }

    /// <summary>
    ///     异步重新加载插件列表
    /// </summary>
    /// <returns>The reload task.</returns>
    public Task ReloadAsync()
    {
        using (this.reloadLock.EnterScope())
        {
            if (this.activeReloadTask is { IsCompleted: false } existingTask)
                return existingTask;

            this.activeReloadTask = this.ReloadCoreAsync();
            return this.activeReloadTask;
        }
    }

    private async Task ReloadCoreAsync()
    {
        this.State              = PluginRepositoryState.InProgress;
        this.LastRefreshAttempt = DateTimeOffset.UtcNow;

        try
        {
            using var response = await this.GetPluginMaster(this.PluginMasterUrl);

            response.EnsureSuccessStatusCode();

            var data         = await response.Content.ReadAsStringAsync();
            var pluginMaster = JsonSerializer.Deserialize<List<RemotePluginManifest>>(data, InternalJSONOptions.Compact) ?? throw new Exception("插件列表反序列化失败，结果为空");

            // A stray null entry must not take down the whole repository.
            pluginMaster.RemoveAll(manifest => manifest is null);
            pluginMaster.Sort((pm1, pm2) => string.Compare(pm1.Name, pm2.Name, StringComparison.Ordinal));

            foreach (var manifest in pluginMaster)
            {
                manifest.SourceRepo = this;
            }

            var validManifests = pluginMaster.Where(this.IsValidManifest).ToList().AsReadOnly();

            this.PluginMaster          = validManifests;
            this.LastError             = null;
            this.LastSuccessfulRefresh = DateTimeOffset.UtcNow;
            this.State                 = PluginRepositoryState.Success;
        }
        catch (Exception ex)
        {
            Log.Error(ex, "仓库数据获取失败：{PluginMasterUrl}", this.PluginMasterUrl);
            this.LastError = ex is OperationCanceledException ?
                                 "请求超时" :
                                 ex.Message;
            this.State = PluginRepositoryState.Fail;
        }
    }

    private bool IsValidManifest(RemotePluginManifest manifest)
    {
        if (manifest.InternalName.IsNullOrWhitespace())
        {
            Log.Error("仓库 {RepoLink} 中存在插件缺少有效的内部名称", PluginMasterUrl);
            return false;
        }

        if (manifest.Name.IsNullOrWhitespace())
        {
            Log.Error("仓库 {RepoLink} 中的插件 {PluginName} 缺少有效的名称", PluginMasterUrl, manifest.InternalName);
            return false;
        }

        // ReSharper disable once ConditionIsAlwaysTrueOrFalse
        if (manifest.AssemblyVersion == null)
        {
            Log.Error("仓库 {RepoLink} 中的插件 {PluginName} 缺少有效的程序集版本", PluginMasterUrl, manifest.InternalName);
            return false;
        }

        if (manifest.TestingAssemblyVersion != null                    &&
            manifest.TestingAssemblyVersion > manifest.AssemblyVersion &&
            manifest.TestingDalamudApiLevel == null)
        {
            Log.Warning
            (
                "仓库 {RepoLink} 中的插件 {PluginName} 有测试版本可用，但未指定测试API版本，需要提供 'TestingDalamudApiLevel' 属性",
                PluginMasterUrl,
                manifest.InternalName
            );
        }

        return true;
    }

    private async Task<HttpResponseMessage> GetPluginMaster(string url, int timeout = HTTP_REQUEST_TIMEOUT_SECONDS)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.CacheControl = new CacheControlHeaderValue
        {
            NoCache = true
        };

        using var requestCts = new CancellationTokenSource(TimeSpan.FromSeconds(timeout));

        return await this.httpClient.SendAsync(request, requestCts.Token);
    }
}
