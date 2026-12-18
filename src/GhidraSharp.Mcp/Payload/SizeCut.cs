using System.Text.Json;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Payload;

/// <summary>
/// Cuts the rows of a reply by their size as JSON, where a count of rows does not bound it: a row that carries a name
/// or samples is as long as they are, and a reply past <see cref="Truncate.HostCeilingChars"/> is one the host does
/// not show whole (D131).
/// </summary>
public static class SizeCut
{
    /// <summary>What the rows of one reply may take, which leaves the rest of the reply its room under the ceiling.</summary>
    public const int RowsChars = Truncate.SoftCapChars;

    // The rows' key, its brackets, and a next_start that a cut sets to another address of the same space.
    private const int RowsFrame = 200;

    /// <summary>
    /// What the rows may take beside <paramref name="rest"/>, the reply without them, where the rest can be long:
    /// <see cref="RowsChars"/>, or less where the rest takes more than the room it leaves.
    /// </summary>
    public static int RowsBeside(object rest) =>
        Math.Min(RowsChars, Truncate.HostCeilingChars - JsonSerializer.Serialize(rest, McpJsonUtilities.DefaultOptions).Length - RowsFrame);

    /// <summary>
    /// How many of the first <paramref name="rows"/> fit in <paramref name="budget"/> characters of JSON, the first of
    /// them whatever its size; <paramref name="budget"/> comes back less what they take.
    /// </summary>
    public static int Fitting<T>(IReadOnlyList<T> rows, ref int budget)
    {
        ArgumentNullException.ThrowIfNull(rows);
        for (var i = 0; i < rows.Count; i++)
        {
            // The comma after it too.
            var chars = JsonSerializer.Serialize(rows[i], McpJsonUtilities.DefaultOptions).Length + 1;
            if (chars > budget && i > 0)
            {
                return i;
            }
            budget -= chars;
        }
        return rows.Count;
    }
}
