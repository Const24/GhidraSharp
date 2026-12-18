using System.Text.Json;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Payload;

/// <summary>
/// Cuts the rows of a reply, and the lists beside them, by their size as JSON, where a count does not bound it: a row
/// that carries a name or samples is as long as they are, a program's blocks are as many as it has, and a reply past
/// <see cref="Truncate.HostCeilingChars"/> is one the host does not show whole (D131).
/// </summary>
public static class SizeCut
{
    /// <summary>What the rows of one reply may take, which leaves the rest of the reply its room under the ceiling.</summary>
    public const int RowsChars = Truncate.SoftCapChars;

    /// <summary>
    /// What the lists of a reply may take under the ceiling beside <paramref name="rest"/>, the reply with every list
    /// empty and its rows as cut, each list's total in it: the rows keep their room, and the lists take what they leave.
    /// </summary>
    public static int ListsBeside(object rest) =>
        Truncate.HostCeilingChars - JsonSerializer.Serialize(rest, McpJsonUtilities.DefaultOptions).Length;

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

    /// <summary>
    /// How many of the first entries of each of <paramref name="lists"/> fit in <paramref name="budget"/> characters of
    /// JSON, the lists filled in the order given and none kept whatever its size: once one list is cut, each later one
    /// keeps none, so the last is the first cut.
    /// </summary>
    public static int[] ListsFitting(IReadOnlyList<IReadOnlyList<object>> lists, int budget)
    {
        ArgumentNullException.ThrowIfNull(lists);
        var kept = new int[lists.Count];
        for (var l = 0; l < lists.Count; l++)
        {
            for (; kept[l] < lists[l].Count; kept[l]++)
            {
                var chars = JsonSerializer.Serialize(lists[l][kept[l]], McpJsonUtilities.DefaultOptions).Length + 1;
                if (chars > budget)
                {
                    return kept;
                }
                budget -= chars;
            }
        }
        return kept;
    }
}
