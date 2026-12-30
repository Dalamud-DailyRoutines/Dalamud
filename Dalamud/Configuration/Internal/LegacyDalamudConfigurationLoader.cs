using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Dalamud.Logging.Internal;
using Newtonsoft.Json;
using Newtonsoft.Json.Serialization;

namespace Dalamud.Configuration.Internal;

/// <summary>
/// 负责检测与一次性反序列化旧版 Newtonsoft.Json 格式的主配置文件，并在损坏时执行备份。
/// </summary>
internal static class LegacyDalamudConfigurationLoader
{
    private static readonly ModuleLog Log = ModuleLog.Create<DalamudConfiguration>();

    private static readonly JsonSerializerSettings LegacySerializerSettings = new()
    {
        TypeNameHandling               = TypeNameHandling.All,
        TypeNameAssemblyFormatHandling = TypeNameAssemblyFormatHandling.Simple,
        SerializationBinder            = new LegacyConfigSerializationBinder(),
        Formatting                     = Formatting.Indented
    };

    /// <summary>
    /// 检测配置文本是否包含旧版 Newtonsoft.Json 类型或集合包装元数据（<c>$type</c> / <c>$values</c>）。
    /// </summary>
    /// <param name="json">配置文件文本。</param>
    /// <returns>若为旧版格式则返回 <see langword="true"/>。</returns>
    public static bool IsLegacyFormat(string json)
    {
        var bytes = Encoding.UTF8.GetBytes(json);
        var reader = new Utf8JsonReader
        (
            bytes,
            new JsonReaderOptions
            {
                CommentHandling     = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            }
        );

        while (reader.Read())
        {
            if (reader.TokenType != JsonTokenType.PropertyName)
                continue;

            if (reader.ValueTextEquals(LEGACY_TYPE_PROPERTY) || reader.ValueTextEquals(LEGACY_VALUES_PROPERTY))
                return true;
        }

        return false;
    }

    /// <summary>
    /// 使用旧版 Newtonsoft.Json 规则反序列化历史配置文件。
    /// </summary>
    /// <param name="json">配置文件文本。</param>
    /// <returns>反序列化结果。</returns>
    public static DalamudConfiguration? Deserialize(string json) =>
        JsonConvert.DeserializeObject<DalamudConfiguration>(json, LegacySerializerSettings);

    /// <summary>
    /// 在反序列化失败准备重建默认配置前，备份原配置文件并清理过旧的损坏副本。
    /// </summary>
    /// <param name="path">原配置文件路径。</param>
    public static void BackupCorruptConfig(string path)
    {
        try
        {
            if (!File.Exists(path))
                return;

            var backupPath = $"{path}{CORRUPT_SUFFIX}.{DateTime.Now:yyyyMMdd-HHmmss}";
            File.Copy(path, backupPath, overwrite: true);
            Log.Warning("Backed up unreadable configuration to {BackupPath}", backupPath);

            var directory = Path.GetDirectoryName(path);
            var fileName  = Path.GetFileName(path);
            if (string.IsNullOrEmpty(directory) || string.IsNullOrEmpty(fileName))
                return;

            var oldBackups = Directory
                             .EnumerateFiles(directory, $"{fileName}{CORRUPT_SUFFIX}.*")
                             .OrderByDescending(File.GetLastWriteTimeUtc)
                             .Skip(MAX_CORRUPT_BACKUPS)
                             .ToArray();

            foreach (var oldBackup in oldBackups)
            {
                try
                {
                    File.Delete(oldBackup);
                }
                catch (Exception ex)
                {
                    Log.Debug(ex, "Failed to delete old corrupt configuration backup {BackupPath}", oldBackup);
                }
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "Failed to backup unreadable configuration at {Path}", path);
        }
    }

    private sealed class LegacyConfigSerializationBinder : DefaultSerializationBinder
    {
        public override Type BindToType(string? assemblyName, string typeName)
        {
            if (typeName.Contains(LEGACY_THIRD_PARTY_REPO_TYPE, StringComparison.Ordinal))
            {
                typeName = typeName.Replace
                (
                    LEGACY_THIRD_PARTY_REPO_TYPE,
                    typeof(PluginRepoSettings).FullName!,
                    StringComparison.Ordinal
                );
            }

            return base.BindToType(assemblyName, typeName);
        }
    }

    #region 常量

    private const string LEGACY_TYPE_PROPERTY         = "$type";
    private const string LEGACY_VALUES_PROPERTY       = "$values";
    private const string LEGACY_THIRD_PARTY_REPO_TYPE = "Dalamud.Configuration.ThirdPartyRepoSettings";
    private const string CORRUPT_SUFFIX               = ".corrupt";
    private const int    MAX_CORRUPT_BACKUPS          = 5;

    #endregion
}
