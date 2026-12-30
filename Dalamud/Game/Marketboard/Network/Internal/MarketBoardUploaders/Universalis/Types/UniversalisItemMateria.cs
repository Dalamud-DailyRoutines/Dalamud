using System.Text.Json.Serialization;

namespace Dalamud.Game.Marketboard.Network.Internal.MarketBoardUploaders.Universalis.Types;

/// <summary>
/// A Universalis API structure.
/// </summary>
internal class UniversalisItemMateria
{
    /// <summary>
    /// Gets or sets the item slot ID.
    /// </summary>
    [JsonPropertyName("slotID")]
    public int SlotId { get; set; }

    /// <summary>
    /// Gets or sets the materia ID.
    /// </summary>
    [JsonPropertyName("materiaID")]
    public int MateriaId { get; set; }
}
