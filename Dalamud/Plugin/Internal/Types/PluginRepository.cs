using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Configuration.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Networking.Http;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Utility;
using Newtonsoft.Json;

namespace Dalamud.Plugin.Internal.Types;

/// <summary>
///     表示单个插件仓库
/// </summary>
internal class PluginRepository
{
    public const string MainRepoUrlGoatCorp = "https://kamori.goats.dev/Plugin/PluginMaster";
    public const string MainRepoUrlSoil     = "https://raw.githubusercontent.com/Dalamud-DailyRoutines/PluginDistD17/main/pluginmaster.json";

    // 非法主库地址
    private static readonly List<string> InvalidMainRepos =
    [
        "https://aonyx.ffxiv.wang/Plugin/PluginMaster",
    ];
    
    // 预置第三方库
    public static readonly HashSet<string> PresetRepos =
    [
        with(StringComparer.OrdinalIgnoreCase),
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
        "https://github.com/Nukoooo/DalamudPlugins/raw/dev/pluginmaster.json"
    ];
    
    private const int HttpRequestTimeoutSeconds = 20;

    private static readonly ModuleLog Log = ModuleLog.Create<PluginRepository>();
    private readonly HttpClient httpClient;

    /// <summary>
    ///     创建插件仓库实例
    /// </summary>
    /// <param name="happyHttpClient">HTTP客户端实例</param>
    /// <param name="pluginMasterUrl">插件主文件地址</param>
    /// <param name="isEnabled">仓库是否启用</param>
    public PluginRepository(HappyHttpClient happyHttpClient, string pluginMasterUrl, bool isEnabled)
    {
        this.httpClient = new(new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            ConnectCallback        = happyHttpClient.SharedHappyEyeballsCallback.ConnectCallback
        })
        {
            Timeout = TimeSpan.FromSeconds(20),
            DefaultRequestHeaders =
            {
                Accept =
                {
                    new MediaTypeWithQualityHeaderValue("application/json")
                },
                CacheControl = new CacheControlHeaderValue
                {
                    NoCache = true
                },
                UserAgent =
                {
                    new ProductInfoHeaderValue("Dalamud", Versioning.GetAssemblyVersion()),
                },
            },
        };

        PluginMasterUrl = pluginMasterUrl;
        IsThirdParty    = pluginMasterUrl != Service<DalamudConfiguration>.Get().MainRepoUrl;
        IsEnabled       = isEnabled;
    }

    /// <summary>
    ///     插件主文件地址
    /// </summary>
    public string PluginMasterUrl { get; }

    /// <summary>
    ///     是否为第三方仓库
    /// </summary>
    public bool IsThirdParty { get; }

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
    ///     创建主仓库实例
    /// </summary>
    /// <param name="happyHttpClient">HTTP客户端实例</param>
    /// <returns>主仓库实例</returns>
    public static PluginRepository CreateMainRepo(HappyHttpClient happyHttpClient)
    {
        // 摊手.jpg
        var dalamudConfig = Service<DalamudConfiguration>.Get();
        if (InvalidMainRepos.Any(x => dalamudConfig.MainRepoUrl.Contains(x, StringComparison.OrdinalIgnoreCase)))
        {
            dalamudConfig.MainRepoUrl = MainRepoUrlSoil;
            dalamudConfig.QueueSave();
        }

        return new(happyHttpClient, dalamudConfig.MainRepoUrl, true);
    }

    /// <summary>
    ///     异步重新加载插件列表
    /// </summary>
    /// <returns>The new state.</returns>
    public async Task ReloadAsync()
    {
        this.State = PluginRepositoryState.InProgress;

        try
        {
            using var response = await this.GetPluginMaster(this.PluginMasterUrl);

            response.EnsureSuccessStatusCode();

            var data = await response.Content.ReadAsStringAsync();
            var pluginMaster = JsonConvert.DeserializeObject<List<RemotePluginManifest>>(data) ?? throw new Exception("插件列表反序列化失败，结果为空");
            pluginMaster.Sort((pm1, pm2) => string.Compare(pm1.Name, pm2.Name, StringComparison.Ordinal));

            // Set the source for each remote manifest. Allows for checking if is 3rd party.
            foreach (var manifest in pluginMaster)
            {
                manifest.SourceRepo = this;
            }

            var validManifests = pluginMaster.Where(this.IsValidManifest).ToList().AsReadOnly();

            // API9 HACK: Force IsHide to false, we should remove that
            if (!this.IsThirdParty)
            {
                foreach (var manifest in validManifests)
                {
                    manifest.IsHide = false;
                }
            }

            this.PluginMaster = validManifests;
            this.LastSuccessfulRefresh = DateTimeOffset.UtcNow;
            this.State = PluginRepositoryState.Success;
        }
        catch (Exception ex)
        {
            Log.Error(ex, "仓库数据获取失败：{PluginMasterUrl}", this.PluginMasterUrl);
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
            Log.Error("仓库 {RepoLink} 中的插件 {PluginName} 缺少有效的版本", PluginMasterUrl, manifest.InternalName);
            return false;
        }

        // ReSharper disable once ConditionIsAlwaysTrueOrFalse
        if (manifest.AssemblyVersion == null)
        {
            Log.Error("仓库 {RepoLink} 中的插件 {PluginName} 缺少有效的程序集版本", PluginMasterUrl,
                      manifest.InternalName);
            return false;
        }

        if (manifest.TestingAssemblyVersion != null                    &&
            manifest.TestingAssemblyVersion > manifest.AssemblyVersion &&
            manifest.TestingDalamudApiLevel == null)
        {
            Log.Warning(
                "仓库 {RepoLink} 中的插件 {PluginName} 有测试版本可用，但未指定测试API版本，需要提供 'TestingDalamudApiLevel' 属性",
                PluginMasterUrl, manifest.InternalName);
        }

        return true;
    }

    private async Task<HttpResponseMessage> GetPluginMaster(string url, int timeout = HttpRequestTimeoutSeconds)
    {
        _ = Service<HappyHttpClient>.Get().SharedHttpClient;

        var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true };

        using var requestCts = new CancellationTokenSource(TimeSpan.FromSeconds(timeout));

        return await httpClient.SendAsync(request, requestCts.Token);
    }
}
