using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>Which journal rows <c>markup_history</c> shows: by kind, by time and by the program a transfer took a value from (D179).</summary>
internal sealed partial record HistoryFilter(IReadOnlySet<string>? Kinds, DateTimeOffset? Since, DateTimeOffset? Until, string? FromProgram)
{
    /// <summary>Every kind a journal row can have.</summary>
    internal static readonly string[] KnownKinds =
    [
        MarkupEntry.RenameKind, MarkupEntry.CommentKind, MarkupEntry.BookmarkKind, MarkupEntry.SetTypeKind,
        MarkupEntry.DefineStructKind, MarkupEntry.DefineFunctionKind, MarkupEntry.RunScriptKind, MarkupEntry.ScriptResultKind, MarkupEntry.AnalyzeKind,
        MarkupEntry.ImportKind, MarkupEntry.WritableOpenKind, MarkupEntry.SaveAttemptKind, MarkupEntry.SaveKind,
        MarkupEntry.JvmDeathKind, MarkupEntry.QuarantineKind, MarkupEntry.ReplayKind, MarkupEntry.CorrectionKind,
        MarkupEntry.DamagedKind,
    ];

    /// <summary>Advertises <see cref="KnownKinds"/> in the schema, which <c>ToolOptions</c> moves onto each entry of the array.</summary>
    [AttributeUsage(AttributeTargets.Parameter)]
    internal sealed class KindsAttribute() : AllowedValuesAttribute([.. KnownKinds]);

    internal bool Filters => Kinds is not null || Since is not null || Until is not null || FromProgram is not null;

    /// <summary>The filter a call asked for, or a refusal that names what the option takes.</summary>
    internal static HistoryFilter Parse(IReadOnlyList<string>? kinds, string? since, string? until, string? fromProgram)
    {
        if (kinds?.Any(kind => !KnownKinds.Contains(kind, StringComparer.Ordinal)) == true)
        {
            var unknown = kinds.First(kind => !KnownKinds.Contains(kind, StringComparer.Ordinal));
            throw new McpException($"unknown kind '{unknown}' in kinds; a row's kind is one of {string.Join(", ", KnownKinds)}");
        }
        var from = Instant(since, nameof(since), throughItsDay: false);
        var to = Instant(until, nameof(until), throughItsDay: true);
        if (from > to)
        {
            throw new McpException($"since {since} is later than until {until}, so no row could lie between them");
        }
        return new HistoryFilter(
            kinds is { Count: > 0 } ? kinds.ToHashSet(StringComparer.Ordinal) : null,
            from,
            to,
            string.IsNullOrWhiteSpace(fromProgram) ? null : CopySuffix().Replace(fromProgram.Trim(), ""));
    }

    internal bool Keeps(MarkupEntry row)
    {
        if (Kinds is not null && (row.Kind is null || !Kinds.Contains(row.Kind)))
        {
            return false;
        }
        // A row with no instant, as a damaged line can be, lies in no span of time.
        if ((Since is not null || Until is not null) && (!TryInstant(row.Timestamp, out var at) || at < Since || at > Until))
        {
            return false;
        }
        // A row names its source by store key, and a caller knows the program_id, which is made from the key (D149).
        return FromProgram is null
            || (row.Detail("from_program") is { Length: >= 16 } key && (key == FromProgram || ProgramSession.IdFor(key) == FromProgram));
    }

    private static DateTimeOffset? Instant(string? value, string option, bool throughItsDay)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }
        if (!IsoShaped().IsMatch(value) || !TryInstant(value, out var at))
        {
            throw new McpException(
                $"{option} '{value}' is not an instant: give it as a row's ts prints it, 2026-01-31T12:00:00Z, read as UTC " +
                "where it names no offset; a date alone is that day, from its first instant as since and through its last as until");
        }
        // A day given as until is meant with its rows: read as its first instant, it would keep none of them.
        return throughItsDay && DateAlone().IsMatch(value) ? at.AddDays(1).AddTicks(-1) : at;
    }

    private static bool TryInstant(string? value, out DateTimeOffset at) =>
        DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out at);

    [GeneratedRegex(@"^\s*\d{4}-\d{2}-\d{2}([Tt ]\S+)?\s*$")]
    private static partial Regex IsoShaped();

    [GeneratedRegex(@"^\s*\d{4}-\d{2}-\d{2}\s*$")]
    private static partial Regex DateAlone();

    // A separate copy shares its parent's store key, so it names the same source.
    [GeneratedRegex(@"_copy\d+$")]
    private static partial Regex CopySuffix();
}
