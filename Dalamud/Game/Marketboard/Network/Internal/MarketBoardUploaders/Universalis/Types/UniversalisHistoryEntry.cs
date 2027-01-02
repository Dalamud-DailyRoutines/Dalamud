using System.Text.Json.Serialization;

namespace Dalamud.Game.Marketboard.Network.Internal.MarketBoardUploaders.Universalis.Types;

/// <summary>
/// A Universalis API structure.
/// </summary>
internal class UniversalisHistoryEntry
{
    /// <summary>
    /// Gets or sets a value indicating whether the item is HQ or not.
    /// </summary>
    [JsonPropertyName("hq")]
    public bool Hq { get; set; }

    /// <summary>
    /// Gets or sets the item price per unit.
    /// </summary>
    [JsonPropertyName("pricePerUnit")]
    public uint PricePerUnit { get; set; }

    /// <summary>
    /// Gets or sets the quantity of items available.
    /// </summary>
    [JsonPropertyName("quantity")]
    public uint Quantity { get; set; }

    /// <summary>
    /// Gets or sets the name of the buyer.
    /// </summary>
    [JsonPropertyName("buyerName")]
    public string BuyerName { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether this item was on a mannequin.
    /// </summary>
    [JsonPropertyName("onMannequin")]
    public bool OnMannequin { get; set; }

    /// <summary>
    /// Gets or sets the seller ID.
    /// </summary>
    [JsonPropertyName("sellerID")]
    public string SellerId { get; set; }

    /// <summary>
    /// Gets or sets the buyer ID.
    /// </summary>
    [JsonPropertyName("buyerID")]
    public string BuyerId { get; set; }

    /// <summary>
    /// Gets or sets the timestamp of the transaction.
    /// </summary>
    [JsonPropertyName("timestamp")]
    public long Timestamp { get; set; }
}
