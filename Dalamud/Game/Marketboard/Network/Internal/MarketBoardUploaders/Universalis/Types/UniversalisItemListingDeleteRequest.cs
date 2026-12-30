using System.Text.Json.Serialization;

namespace Dalamud.Game.Marketboard.Network.Internal.MarketBoardUploaders.Universalis.Types;

/// <summary>
/// Request payload for market board purchases.
/// </summary>
internal class UniversalisItemListingDeleteRequest
{
    /// <summary>
    /// Gets or sets the object ID of the retainer associated with the sale.
    /// </summary>
    [JsonPropertyName("retainerID")]
    public string RetainerId { get; set; }

    /// <summary>
    /// Gets or sets the object ID of the item listing.
    /// </summary>
    [JsonPropertyName("listingID")]
    public string ListingId { get; set; }

    /// <summary>
    /// Gets or sets the quantity of the item that was purchased.
    /// </summary>
    [JsonPropertyName("quantity")]
    public uint Quantity { get; set; }

    /// <summary>
    /// Gets or sets the unit price of the item.
    /// </summary>
    [JsonPropertyName("pricePerUnit")]
    public uint PricePerUnit { get; set; }

    /// <summary>
    /// Gets or sets the uploader ID.
    /// </summary>
    [JsonPropertyName("uploaderID")]
    public string UploaderId { get; set; }
}
