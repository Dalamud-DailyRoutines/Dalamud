using System.Collections.Concurrent;
using System.IO;
using System.Threading.Tasks;

using Dalamud.Internal.AddonToolkit.Interfaces;

namespace Dalamud.Game.NativeUi;

internal sealed class DalamudAtkEnvironment : IATKEnvironment
{
    private readonly ConcurrentDictionary<nint, Type> sharedNodeMap = [];

    public DalamudAtkEnvironment(DirectoryInfo configDirectory)
    {
        this.ConfigDirectory = configDirectory;
        this.ConfigDirectory.Create();
    }

    public string HostID => HOST_ID;

    public DirectoryInfo ConfigDirectory { get; }

    public string AssetDirectory => this.ConfigDirectory.FullName;

    public ConcurrentDictionary<nint, Type> GetOrCreateSharedNodeMap() => this.sharedNodeMap;

    public void RelinquishSharedNodeMap() => this.sharedNodeMap.Clear();

    public Task WriteAllTextAsync(string path, string content) => File.WriteAllTextAsync(path, content);

    public Task<string> ReadAllTextAsync(string path) => File.ReadAllTextAsync(path);

    #region 常量

    private const string HOST_ID = "Dalamud";

    #endregion
}
