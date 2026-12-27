using System.Globalization;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Mcp;

/// <summary>The form of a <c>program_id</c>: made from a store key, made for a separate copy, and told from another text.</summary>
internal static partial class ProgramIds
{
    /// <summary>
    /// The id of the program a store key names: sixteen hex digits of the binary's content, as an agent carries it on
    /// every call and a collision needs some four billion binaries, and for an import after the first a dash and its tag (D123).
    /// </summary>
    internal static string For(string key) =>
        "prog_" + key[..16] + (AnalysisStore.ImportTagOfKey(key) is { } tag ? "-" + tag : "");

    /// <summary>The id of the <paramref name="number"/>th separate copy this server took of the program a store key names.</summary>
    internal static string ForCopy(string key, int number) =>
        For(key) + "_copy" + number.ToString(CultureInfo.InvariantCulture);

    /// <summary>Whether <paramref name="text"/> has the shape <see cref="For"/> and <see cref="ForCopy"/> give.</summary>
    internal static bool IsOne(string text) => Shape().IsMatch(text);

    [GeneratedRegex("^prog_[0-9a-f]{16}(-[0-9a-f]{8})?(_copy[0-9]+)?$", RegexOptions.CultureInvariant)]
    private static partial Regex Shape();
}
