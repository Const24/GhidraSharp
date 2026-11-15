using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// What a seed file states: <c>address&lt;TAB&gt;function[&lt;TAB&gt;name]</c>, <c>address&lt;TAB&gt;code</c> and
/// <c>address&lt;TAB&gt;pointers&lt;TAB&gt;count</c>, with <c>#</c> comment lines. A line that says anything else refuses
/// the import, as a seed dropped in silence looks like a function analysis could not find.
/// </summary>
internal sealed partial record SeedList(
    IReadOnlyList<string> Code, IReadOnlyList<FunctionSeed> Functions, IReadOnlyList<PointerTable> Pointers, string Sha256)
{
    private const int MostPointers = 4096;

    [GeneratedRegex(@"^([A-Za-z_][\w.]*:)?(0[xX])?[0-9a-fA-F]+$")]
    private static partial Regex AddressShape();

    /// <summary>The file at <paramref name="path"/>, which has to exist and parse.</summary>
    public static SeedList Read(string path)
    {
        if (!File.Exists(path))
        {
            throw new McpException($"seedFile '{path}' does not exist");
        }
        var bytes = File.ReadAllBytes(path);
        try
        {
            return Parse(Encoding.UTF8.GetString(bytes), Convert.ToHexStringLower(SHA256.HashData(bytes)));
        }
        catch (FormatException ex)
        {
            throw new McpException($"seedFile '{path}' {ex.Message}", ex);
        }
    }

    /// <summary>The seeds in <paramref name="text"/>.</summary>
    /// <exception cref="FormatException">A line is neither a comment nor a seed; the message says which.</exception>
    public static SeedList Parse(string text, string sha256)
    {
        var code = new List<string>();
        var functions = new List<FunctionSeed>();
        var pointers = new List<PointerTable>();
        var number = 0;
        foreach (var raw in text.ReplaceLineEndings("\n").Split('\n'))
        {
            number++;
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }
            var fields = line.Split('\t');
            if (fields.Length < 2 || !AddressShape().IsMatch(fields[0].Trim()))
            {
                throw new FormatException($"line {number}: expected an address, a tab and a kind, not '{line}'");
            }
            var address = fields[0].Trim();
            switch (fields[1].Trim())
            {
                case "function" when fields.Length <= 3:
                    functions.Add(new FunctionSeed { Address = address, Name = fields.Length == 3 ? fields[2].Trim() : "" });
                    break;
                case "code" when fields.Length == 2:
                    code.Add(address);
                    break;
                case "pointers" when fields.Length == 3:
                    pointers.Add(new PointerTable { Address = address, Count = PointerCount(fields[2].Trim(), number) });
                    break;
                default:
                    throw new FormatException(
                        $"line {number}: '{line}' is none of 'address, function, optional name', 'address, code' and " +
                        "'address, pointers, count'");
            }
        }
        return new SeedList(code, functions, pointers, sha256);
    }

    private static int PointerCount(string text, int number) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var count)
            && count is >= 1 and <= MostPointers
            ? count
            : throw new FormatException($"line {number}: the pointer count is '{text}'; it takes 1 to {MostPointers}, in decimal");
}
