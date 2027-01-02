using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Dalamud.Game.Marketboard.Network.Internal.MarketBoardUploaders.Universalis.Types;

/// <summary>
/// A Universalis API structure.
/// </summary>
internal class UniversalisItemUploadRequest
{
    /// <summary>
    /// Gets or sets the world ID.
    /// </summary>
    [JsonPropertyName("worldID")]
    public uint WorldId { get; set; }

    /// <summary>
    /// Gets or sets the item ID.
    /// </summary>
    [JsonPropertyName("itemID")]
    public uint ItemId { get; set; }

    /// <summary>
    /// Gets or sets the list of available items.
    /// </summary>
    [JsonPropertyName("listings")]
    public List<UniversalisItemListingsEntry> Listings { get; set; }

    /// <summary>
    /// Gets or sets the list of available entries.
    /// </summary>
    [JsonPropertyName("entries")]
    public List<UniversalisHistoryEntry> Sales { get; set; }

    /// <summary>
    /// Gets or sets the uploader ID.
    /// </summary>
    [JsonPropertyName("uploaderID")]
    public string UploaderId { get; set; }
}
