using System.Text.Json.Serialization;

namespace Dalamud.Game.Marketboard.Network.Internal.MarketBoardUploaders.Universalis.Types;

/// <summary>
/// A Universalis API structure.
/// </summary>
internal class UniversalisTaxUploadRequest
{
    /// <summary>
    /// Gets or sets the uploader's ID.
    /// </summary>
    [JsonPropertyName("uploaderID")]
    public string UploaderId { get; set; }

    /// <summary>
    /// Gets or sets the world to retrieve data from.
    /// </summary>
    [JsonPropertyName("worldID")]
    public uint WorldId { get; set; }

    /// <summary>
    /// Gets or sets tax data for each city's market.
    /// </summary>
    [JsonPropertyName("marketTaxRates")]
    public UniversalisTaxData TaxData { get; set; }
}
