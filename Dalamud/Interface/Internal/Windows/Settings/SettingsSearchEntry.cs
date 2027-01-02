namespace Dalamud.Interface.Internal.Windows.Settings;

/// <summary>
/// 可搜索的设置项元数据。
/// </summary>
/// <param name="Title">设置项标题。</param>
/// <param name="Description">设置项说明。</param>
/// <param name="SectionTitle">所属区块标题。</param>
/// <param name="Keywords">附加搜索关键词。</param>
/// <param name="DrawAction">在搜索结果中绘制该设置项的回调。</param>
/// <param name="IsVisible">可选可见性判断，返回 false 时不参与搜索。</param>
/// <param name="GroupKey">可选分组键，用于复合卡片去重绘制。</param>
/// <param name="OnNavigate">可选页内定位回调。</param>
internal sealed record SettingsSearchEntry
(
    string      Title,
    string?     Description,
    string      SectionTitle,
    string?     Keywords,
    Action      DrawAction,
    Func<bool>? IsVisible  = null,
    string?     GroupKey   = null,
    Action?     OnNavigate = null
)
{
    /// <summary>
    /// Gets a value indicating whether 该设置项当前环境可用且参与搜索。
    /// </summary>
    public bool IsAvailable => this.IsVisible == null || this.IsVisible();

    /// <summary>
    /// 判断是否匹配全部以空格分隔的关键词（忽略大小写）。
    /// </summary>
    /// <param name="query">搜索文本。</param>
    /// <returns>是否匹配。</returns>
    public bool Matches(string query)
    {
        if (!this.IsAvailable)
            return false;

        if (string.IsNullOrWhiteSpace(query))
            return true;

        var span = query.AsSpan();

        while (!span.IsEmpty)
        {
            span = span.TrimStart();
            if (span.IsEmpty)
                break;

            var spaceIndex = span.IndexOf(' ');
            var token = spaceIndex < 0 ?
                            span :
                            span[..spaceIndex];

            if (!this.ContainsToken(token))
                return false;

            span = spaceIndex < 0 ?
                       ReadOnlySpan<char>.Empty :
                       span[(spaceIndex + 1)..];
        }

        return true;
    }

    private bool ContainsToken(ReadOnlySpan<char> token) =>
        this.Title.AsSpan().Contains(token, StringComparison.OrdinalIgnoreCase)                                                    ||
        (!string.IsNullOrEmpty(this.Description) && this.Description.AsSpan().Contains(token, StringComparison.OrdinalIgnoreCase)) ||
        this.SectionTitle.AsSpan().Contains(token, StringComparison.OrdinalIgnoreCase)                                             ||
        (!string.IsNullOrEmpty(this.Keywords) && this.Keywords.AsSpan().Contains(token, StringComparison.OrdinalIgnoreCase));
}
