using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Dalamud.Game.Marketboard.Network.Internal.MarketBoardUploaders.Universalis.Types;

/// <summary>
/// A Universalis API structure.
/// </summary>
internal class UniversalisItemListingsEntry
{
    /// <summary>
    /// Gets or sets the listing ID.
    /// </summary>
    [JsonPropertyName("listingID")]
    public string ListingId { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the item is HQ.
    /// </summary>
    [JsonPropertyName("hq")]
    public bool Hq { get; set; }

    /// <summary>
    /// Gets or sets the item price per unit.
    /// </summary>
    [JsonPropertyName("pricePerUnit")]
    public uint PricePerUnit { get; set; }

    /// <summary>
    /// Gets or sets the item quantity.
    /// </summary>
    [JsonPropertyName("quantity")]
    public uint Quantity { get; set; }

    /// <summary>
    /// Gets or sets the name of the retainer selling the item.
    /// </summary>
    [JsonPropertyName("retainerName")]
    public string RetainerName { get; set; }

    /// <summary>
    /// Gets or sets the ID of the retainer selling the item.
    /// </summary>
    [JsonPropertyName("retainerID")]
    public string RetainerId { get; set; }

    /// <summary>
    /// Gets or sets the name of the user who created the entry.
    /// </summary>
    [JsonPropertyName("creatorName")]
    public string CreatorName { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the item is on a mannequin.
    /// </summary>
    [JsonPropertyName("onMannequin")]
    public bool OnMannequin { get; set; }

    /// <summary>
    /// Gets or sets the seller ID.
    /// </summary>
    [JsonPropertyName("sellerID")]
    public string SellerId { get; set; }

    /// <summary>
    /// Gets or sets the ID of the user who created the entry.
    /// </summary>
    [JsonPropertyName("creatorID")]
    public string CreatorId { get; set; }

    /// <summary>
    /// Gets or sets the ID of the dye on the item.
    /// </summary>
    [JsonPropertyName("stainID")]
    public int StainId { get; set; }

    /// <summary>
    /// Gets or sets the city where the selling retainer resides.
    /// </summary>
    [JsonPropertyName("retainerCity")]
    public int RetainerCity { get; set; }

    /// <summary>
    /// Gets or sets the last time the entry was reviewed.
    /// </summary>
    [JsonPropertyName("lastReviewTime")]
    public long LastReviewTime { get; set; }

    /// <summary>
    /// Gets or sets the materia attached to the item.
    /// </summary>
    [JsonPropertyName("materia")]
    public List<UniversalisItemMateria> Materia { get; set; }
}
