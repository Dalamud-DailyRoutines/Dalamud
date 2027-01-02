using System.Collections.Generic;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 单个插件在当前方案中的期望启用状态及所属自定义文件夹摘要。
/// </summary>
/// <param name="IsWanted">当前生效方案是否希望启用此插件。</param>
/// <param name="FolderCount">此插件所属的自定义文件夹数量。</param>
/// <param name="MemberFolderGUIDs">此插件所属的自定义文件夹 GUID 列表。</param>
internal sealed record ProfilePluginSummary
(
    bool                IsWanted,
    int                 FolderCount,
    IReadOnlyList<Guid> MemberFolderGUIDs
);
