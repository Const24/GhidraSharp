using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>What <c>transfer_markup</c> refuses before it reads a program: each refusal names what to change.</summary>
public sealed class TransferRefusalTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly string _root = Directory.CreateTempSubdirectory("ghidrasharp-refusal-").FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    // No program is open, so a call that got past its refusal ends in "no program ... is open" and not in the text asked for.
    private async Task<string> RefusalAsync(int maxOpen = 2, string onConflict = "keep_target", int minInstructions = 5)
    {
        using var journal = new MarkupJournal(Path.Combine(_root, "journal"));
        await using var sessions = Integration.ToolBench.NewSessions(
            new GhidraServerOptions(), new PersistStore(Path.Combine(_root, "store")), journal, maxOpen: maxOpen, resolver: new DirectoryProgramResolver(_root));
        var refused = await Assert.ThrowsAsync<McpException>(() => AnnotationTools.TransferMarkup(
            sessions, journal, "prog_old", "prog_new", onConflict: onConflict, minInstructions: minInstructions, ct: Ct));
        return refused.Message;
    }

    [Fact]
    public async Task An_on_conflict_that_is_neither_side_is_refused_with_the_two_it_takes() =>
        Assert.Equal("unknown onConflict 'newest'; use keep_target or keep_source", await RefusalAsync(onConflict: "newest"));

    [Theory]
    [InlineData(0)]
    [InlineData(-3)]
    public async Task A_floor_below_one_instruction_is_refused(int minInstructions) =>
        Assert.Equal(
            $"minInstructions is {minInstructions}; a function has at least 1 instruction",
            await RefusalAsync(minInstructions: minInstructions));

    // Both programs hold a JVM for the pass, and with one slot the second can never be resident beside the first: the
    // refusal a full pool gives, to save or close a program, would send the caller round for nothing.
    [Fact]
    public async Task One_program_slot_is_refused_by_the_number_of_slots_and_not_by_advice_to_free_one()
    {
        var refusal = await RefusalAsync(maxOpen: 1);

        Assert.Contains("needs two program slots", refusal, StringComparison.Ordinal);
        Assert.Contains("--max-open is 1", refusal, StringComparison.Ordinal);
    }

    // The control for the three above: nothing refuses a well-formed call before it looks for its programs, and a floor
    // of one instruction, the boundary of the refusal, is well formed.
    [Theory]
    [InlineData(AnnotationTools.DefaultMinInstructions)]
    [InlineData(1)]
    public async Task A_well_formed_call_gets_as_far_as_its_programs(int minInstructions) =>
        Assert.Contains("no program 'prog_new' is open", await RefusalAsync(minInstructions: minInstructions), StringComparison.Ordinal);

    [Theory]
    [InlineData("SuperH:BE:32:SH-1", "SuperH:BE:32:SH-2", true)]
    [InlineData("superh:BE:32:SH-2", "SuperH:BE:32:SH-2", true)]
    [InlineData("ARM:LE:32:v7", "ARM:BE:32:v7", true)]
    [InlineData("x86:LE:32:default", "x86:LE:64:default", true)]
    [InlineData("x86:LE:32:default", "SuperH:BE:32:SH-2", false)]
    [InlineData("ARM:LE:32:v7", "AARCH64:LE:64:v8A", false)]
    // One instruction family under two of Ghidra's names: the answer is about the names, which is why it only words a note.
    [InlineData("SuperH4:BE:32:default", "SuperH:BE:32:SH-2", false)]
    public void Two_languages_are_one_processor_by_name_when_the_first_field_of_their_ids_is(string one, string other, bool same) =>
        Assert.Equal(same, AnnotationTools.SameProcessor(one, other));
}
