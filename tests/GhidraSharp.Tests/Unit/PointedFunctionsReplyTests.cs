using System.Globalization;
using System.Text.Json;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// What <c>define_pointed_functions</c> answers once the engine has answered: its rows end where the reply's size does,
/// and its counts are of every pointer (D220).
/// </summary>
public sealed class PointedFunctionsReplyTests
{
    private static ProgramSession Session() => new()
    {
        ProgramId = "prog_test",
        Sha256 = "00",
        SourcePath = "",
        GprPath = "",
        ProgramName = "",
        Functions = 0,
        Writable = true,
    };

    // A failed row as the engine wrote it on a table of 4096 pointers into data, where 256 rows were 41,549 characters.
    private static SeedOutcome DefinedData(int slot) => new()
    {
        Kind = "pointer",
        Address = Hex(0x800 + (4 * slot)),
        Target = Hex(0x10000 + (8 * slot)),
        Outcome = "failed",
        Reason = "defined_data",
        Detail = Hex(0x10000 + (8 * slot)) + " holds defined data; clear it first if it is really code",
    };

    private static SeedOutcome Unused(int slot) => new()
    {
        Kind = "pointer",
        Address = Hex(0x800 + (4 * slot)),
        Outcome = "failed",
        Reason = "null_pointer",
    };

    private static string Hex(int address) => address.ToString("x8", CultureInfo.InvariantCulture);

    private static int Chars(object value) => JsonSerializer.Serialize(value, McpJsonUtilities.DefaultOptions).Length;

    private static async Task<object> AnswerAsync(IReadOnlyList<SeedOutcome> pointers)
    {
        var root = Directory.CreateTempSubdirectory("ghs_pointed_reply_").FullName;
        try
        {
            using var journal = new MarkupJournal(root);
            return await AnnotationTools.AnswerPointedFunctionsAsync(
                Session(), journal, new PointedFunctions { Pointers = pointers });
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Rows_that_pass_the_reply_size_end_where_it_does_and_the_counts_and_total_are_of_every_pointer()
    {
        var pointers = Enumerable.Range(0, 4096).Select(DefinedData).ToList();
        // The fixture's premise: the 256 rows a count alone keeps are past what the rows of a reply may take.
        Assert.True(Chars(pointers.Take(AnnotationTools.MostPointerRows).Select(Row).ToList()) > SizeCut.RowsChars);

        var reply = await AnswerAsync(pointers);

        var rows = ((IEnumerable<object>)ToolReply.Field(reply, "pointers")!).ToList();
        Assert.InRange(Chars(rows), 1, SizeCut.RowsChars);
        Assert.InRange(Chars(reply), 1, Truncate.HostCeilingChars);
        Assert.InRange(rows.Count, 1, AnnotationTools.MostPointerRows - 1);
        Assert.Equal(
            pointers.Take(rows.Count).Select(p => p.Address),
            rows.Select(row => (string?)ToolReply.Field(row, "pointer")));
        Assert.Equal(4096, ToolReply.Field(reply, "pointers_total"));
        Assert.Equal((0, 0, 4096), (ToolReply.Field(reply, "created"), ToolReply.Field(reply, "existing"), ToolReply.Field(reply, "failed")));
    }

    [Fact]
    public async Task A_table_whose_rows_fit_lists_each_and_gives_no_total()
    {
        // The control: short rows go whole up to the count, and a table no longer than that names no total.
        var reply = await AnswerAsync([.. Enumerable.Range(0, AnnotationTools.MostPointerRows).Select(Unused)]);

        Assert.Equal(AnnotationTools.MostPointerRows, ((IEnumerable<object>)ToolReply.Field(reply, "pointers")!).Count());
        Assert.Null(ToolReply.Field(reply, "pointers_total"));
    }

    private static object Row(SeedOutcome row) => new
    {
        pointer = row.Address,
        target = row.Target,
        outcome = row.Outcome,
        name = row.Name,
        reason = row.Reason,
        detail = row.Detail,
        carved_from = row.CarvedFrom,
    };
}
