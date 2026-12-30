using System.Text.Json.Serialization;

namespace Dalamud.Game.Marketboard.Network.Internal.MarketBoardUploaders.Universalis.Types;

/// <summary>
/// A Universalis API structure.
/// </summary>
internal class UniversalisTaxData
{
    /// <summary>
    /// Gets or sets Limsa Lominsa's current tax rate.
    /// </summary>
    [JsonPropertyName("limsaLominsa")]
    public uint LimsaLominsa { get; set; }

    /// <summary>
    /// Gets or sets Gridania's current tax rate.
    /// </summary>
    [JsonPropertyName("gridania")]
    public uint Gridania { get; set; }

    /// <summary>
    /// Gets or sets Ul'dah's current tax rate.
    /// </summary>
    [JsonPropertyName("uldah")]
    public uint Uldah { get; set; }

    /// <summary>
    /// Gets or sets Ishgard's current tax rate.
    /// </summary>
    [JsonPropertyName("ishgard")]
    public uint Ishgard { get; set; }

    /// <summary>
    /// Gets or sets Kugane's current tax rate.
    /// </summary>
    [JsonPropertyName("kugane")]
    public uint Kugane { get; set; }

    /// <summary>
    /// Gets or sets The Crystarium's current tax rate.
    /// </summary>
    [JsonPropertyName("crystarium")]
    public uint Crystarium { get; set; }

    /// <summary>
    /// Gets or sets Old Sharlayan's current tax rate.
    /// </summary>
    [JsonPropertyName("sharlayan")]
    public uint Sharlayan { get; set; }

    /// <summary>
    /// Gets or sets Tuliyollal's current tax rate.
    /// </summary>
    [JsonPropertyName("tuliyollal")]
    public uint Tuliyollal { get; set; }
}
