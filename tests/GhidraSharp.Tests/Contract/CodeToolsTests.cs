using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary><c>function</c> over the real client and a fake server: what a caller sees of each outcome.</summary>
public sealed class CodeToolsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Full_detail_reports_a_failed_decompile_and_does_not_show_it_as_empty_text()
    {
        await using var server = await FakeServer.StartAsync<FailedDecompileFake>();

        var reply = await CodeTools.FunctionOf(server.Client, default, "0x1000", full: true, offset: 0, Ct);

        Assert.Equal(FailedDecompileFake.Reason, ToolReply.Field(reply, "decompile_error"));
        Assert.Null(ToolReply.Field(reply, "decompilation"));
        // One failed facet does not cost the caller the others.
        Assert.Equal("int fn(int p)", ToolReply.Field(reply, "signature"));
        Assert.Equal(["caller_a"], (IEnumerable<string>)ToolReply.Field(reply, "callers")!);
    }

    [Fact]
    public async Task Full_detail_decompiles_the_function_it_resolved_and_not_the_first_of_that_name()
    {
        await using var server = await FakeServer.StartAsync<SharedNameFake>();

        var reply = await CodeTools.FunctionOf(server.Client, default, "0x2000", full: true, offset: 0, Ct);

        Assert.Equal(SharedNameFake.SecondEntry, ToolReply.Field(reply, "entry"));
        var code = Assert.IsType<TextBlock>(ToolReply.Field(reply, "decompilation"));
        Assert.Equal(SharedNameFake.SecondCode, code.Text);
        Assert.Null(ToolReply.Field(reply, "decompile_error"));
    }

    [Theory]
    [InlineData("fulll")]
    [InlineData("brief")]
    [InlineData("")]
    [InlineData(null)]
    public async Task An_unknown_detail_is_refused_before_any_session_is_touched(string? detail)
    {
        // A null manager: reaching it would be a NullReferenceException, not this refusal. A typo must not
        // pay for bringing a suspended program back.
        var refused = await Assert.ThrowsAsync<McpException>(
            () => CodeTools.Function(null!, "prog_1", "main", detail!, ct: Ct));

        Assert.Contains("summary", refused.Message, StringComparison.Ordinal);
        Assert.Contains("full", refused.Message, StringComparison.Ordinal);
        Assert.Contains("calls", refused.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("full", "Full")]
    [InlineData("FULL", "Full")]
    [InlineData("summary", "Summary")]
    [InlineData("Summary", "Summary")]
    [InlineData("Calls", "Calls")]
    public void Each_detail_is_read_in_any_case(string detail, string level) =>
        Assert.Equal(level, CodeTools.ParseDetail(detail).ToString());

    [Fact]
    public async Task Summary_carries_only_the_prototype()
    {
        // No decompile fake here: this one answers UNIMPLEMENTED, so a summary that decompiled would throw.
        await using var server = await FakeServer.StartAsync<SharedNameFake.NoDecompile>();

        var reply = await CodeTools.FunctionOf(server.Client, default, "0x2000", full: false, offset: 0, Ct);

        Assert.Equal("dup", ToolReply.Field(reply, "name"));
        Assert.Null(reply.GetType().GetProperty("decompilation"));
    }

    // The decompiled C of one function ran to 50,000 characters in the field, when only its variables and callers
    // were wanted. The fake answers UNIMPLEMENTED to a decompile, so a full read that still ran it would throw.
    [Fact]
    public async Task Full_detail_without_decompile_gives_the_rest_and_does_not_run_the_decompiler()
    {
        await using var server = await FakeServer.StartAsync<SharedNameFake.NoDecompile>();

        var reply = await CodeTools.FunctionOf(server.Client, default, "0x2000", full: true, offset: 0, decompile: false, Ct);

        Assert.Equal(SharedNameFake.SecondEntry, ToolReply.Field(reply, "entry"));
        Assert.NotNull(ToolReply.Field(reply, "parameters"));
        Assert.Null(ToolReply.Field(reply, "decompilation"));
        Assert.Null(ToolReply.Field(reply, "decompile_error"));
    }

    // Without it a summary sends the caller to list_functions, or to a full read, to learn how big it is.
    [Fact]
    public async Task Summary_says_how_many_addresses_the_body_holds()
    {
        await using var server = await FakeServer.StartAsync<SharedNameFake.NoDecompile>();

        var reply = await CodeTools.FunctionOf(server.Client, default, "0x2000", full: false, offset: 0, Ct);

        Assert.Equal(SharedNameFake.SecondSize, ToolReply.Field(reply, "size"));
    }

    [Fact]
    public async Task An_empty_callers_list_says_what_it_did_not_look_at()
    {
        await using var server = await FakeServer.StartAsync<SharedNameFake>();

        var reply = await CodeTools.FunctionOf(server.Client, default, "0x2000", full: true, offset: 0, Ct);

        Assert.Empty((IEnumerable<string>)ToolReply.Field(reply, "callers")!);
        Assert.Contains("xrefs", (string)ToolReply.Field(reply, "callers_scope")!, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("shared")]
    [InlineData("dead")]   // could be an address, and a shared name still is not one
    public async Task A_name_several_functions_have_is_refused_with_their_entries(string name)
    {
        await using var server = await FakeServer.StartAsync<AmbiguousNameFake>();

        foreach (var read in new Func<Task<object>>[]
        {
            () => CodeTools.FunctionOf(server.Client, default, name, full: false, offset: 0, Ct),
            () => CodeTools.DecompileOf(server.Client, default, name, offset: 0, Ct),
            // These two read a name as every tool that acts on a function does (D228), and took an address only before.
            () => GraphTools.FingerprintOf(server.Client, name, Ct),
            () => GraphTools.CallGraphOf(server.Client, name, "down", depth: null, target: null, offset: 0, limit: 100, Ct),
        })
        {
            var refused = await Assert.ThrowsAsync<AmbiguousFunctionNameException>(read);
            Assert.Equal(name, refused.Name);
            Assert.Equal(AmbiguousNameFake.Entries, refused.Entries);
        }
    }

    // What list_functions and imports print for an entry. Asked for as a name, each finds nothing.
    [Theory]
    [InlineData("00001000")]
    [InlineData("ram:00001000")]
    [InlineData("EXTERNAL:00000001")]
    public async Task Decompile_and_function_take_an_address_as_the_lists_print_it(string address)
    {
        await using var server = await FakeServer.StartAsync<AddressOnlyFake>();

        Assert.Equal(AddressOnlyFake.Entry, ToolReply.Field(await CodeTools.DecompileOf(server.Client, default, address, offset: 0, Ct), "entry"));
        Assert.Equal(AddressOnlyFake.Entry, ToolReply.Field(await CodeTools.FunctionOf(server.Client, default, address, full: false, offset: 0, Ct), "entry"));
    }

    [Theory]
    [InlineData(ImportedCodeFake.Import)]
    [InlineData("0x" + ImportedCodeFake.Placeholder)]
    public async Task Decompile_of_an_imported_function_is_refused_with_the_reason(string address)
    {
        await using var server = await FakeServer.StartAsync<ImportedCodeFake>();

        var refused = await Assert.ThrowsAsync<McpException>(
            () => CodeTools.DecompileOf(server.Client, default, address, offset: 0, Ct));

        Assert.Contains("'imported_fn'", refused.Message, StringComparison.Ordinal);
        Assert.Contains("no code in this program", refused.Message, StringComparison.Ordinal);
    }

    // An import's entry is not in memory, so the engine has no body to walk and would fail on it unexplained.
    [Fact]
    public async Task Calls_detail_of_an_imported_function_is_refused_with_the_reason()
    {
        await using var server = await FakeServer.StartAsync<ImportedCodeFake>();

        var refused = await Assert.ThrowsAsync<McpException>(
            () => CodeTools.CallsOf(server.Client, ImportedCodeFake.Import, Ct));

        Assert.Contains("'imported_fn'", refused.Message, StringComparison.Ordinal);
        Assert.Contains("no code in this program", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_stub_that_forwards_to_an_import_still_decompiles()
    {
        await using var server = await FakeServer.StartAsync<ImportedCodeFake>();

        var reply = await CodeTools.DecompileOf(server.Client, default, "0x" + ImportedCodeFake.Stub, offset: 0, Ct);

        Assert.Equal(true, ToolReply.Field(reply, "is_success"));
    }

    [Fact]
    public async Task A_name_that_finds_nothing_is_refused_and_not_read_as_an_address()
    {
        await using var server = await FakeServer.StartAsync<AddressOnlyFake>();

        var refused = await Assert.ThrowsAsync<GhidraException>(() => CodeTools.FunctionOf(server.Client, default, "Foo::bad", full: false, offset: 0, Ct));

        // This server lists no imports either, and what it said of the name is the answer still.
        Assert.Contains("no function found at name Foo::bad", refused.Message, StringComparison.Ordinal);
    }

    // "no function found" was all four tools said, and code no function covers is the usual find on a raw image.
    [Theory]
    [InlineData("instruction", NoFunctionFake.Asked, "an instruction is there")]
    [InlineData("instruction", "00003ffe", "inside the instruction at 00003ffe")]
    [InlineData("data", NoFunctionFake.Asked, "defined data is there")]
    [InlineData("undefined", NoFunctionFake.Asked, "are undefined")]
    [InlineData("", "", "no memory block holds")]
    public async Task An_address_no_function_holds_is_refused_with_what_is_there(string unit, string start, string says)
    {
        await using var server = await FakeServer.StartAsync(new NoFunctionFake(new DescribeAddressReply
        {
            Success = true,
            Address = NoFunctionFake.Asked,
            MemoryBlock = unit.Length == 0 ? "" : ".text",
            CodeUnit = unit,
            CodeUnitStart = start,
        }));

        foreach (var read in Reads(server.Client, "0x4000"))
        {
            var refused = await Assert.ThrowsAsync<McpException>(read);
            Assert.Contains("no function holds " + NoFunctionFake.Asked, refused.Message, StringComparison.Ordinal);
            Assert.Contains(says, refused.Message, StringComparison.Ordinal);
        }
    }

    // decompile named define_function alone, which a read-only caller cannot use, while its own asEntry reads the
    // code; a tool with no asEntry must not name one.
    [Theory]
    [InlineData("instruction", NoFunctionFake.Asked, true)]
    [InlineData("instruction", "00003ffe", true)]
    [InlineData("undefined", NoFunctionFake.Asked, true)]
    [InlineData("data", NoFunctionFake.Asked, false)]
    [InlineData("", "", false)]
    public async Task A_refusal_names_asEntry_only_from_the_tool_that_takes_it_and_only_over_what_it_reads(string unit, string start, bool codeMayBeThere)
    {
        await using var server = await FakeServer.StartAsync(new NoFunctionFake(new DescribeAddressReply
        {
            Success = true,
            Address = NoFunctionFake.Asked,
            MemoryBlock = unit.Length == 0 ? "" : ".text",
            CodeUnit = unit,
            CodeUnitStart = start,
        }));

        var reads = Reads(server.Client, "0x4000");
        for (var i = 0; i < reads.Length; i++)
        {
            var refused = await Assert.ThrowsAsync<McpException>(reads[i]);
            var decompile = i == 1;
            // At the address the code unit starts at, which inside an instruction is not the one asked about: asEntry there fails.
            Assert.Equal(decompile && codeMayBeThere, refused.Message.Contains($"asEntry: true at {start} ", StringComparison.Ordinal));
            Assert.Equal(decompile && codeMayBeThere, refused.Message.Contains("asEntry: true", StringComparison.Ordinal));
            Assert.Equal(codeMayBeThere, refused.Message.Contains("define_function", StringComparison.Ordinal));
        }
    }

    // What the engine said is the better answer wherever the address does not settle it.
    [Theory]
    [InlineData(false, "")]
    [InlineData(true, "fn")]
    public async Task A_failure_the_address_does_not_explain_is_passed_on(bool described, string function)
    {
        await using var server = await FakeServer.StartAsync(new NoFunctionFake(described
            ? new DescribeAddressReply { Success = true, Address = NoFunctionFake.Asked, MemoryBlock = ".text", FunctionName = function, FunctionEntry = "00003000" }
            : new DescribeAddressReply { Success = false, Error = "bad address" }));

        foreach (var read in Reads(server.Client, "0x4000"))
        {
            var refused = await Assert.ThrowsAsync<GhidraException>(read);
            Assert.Contains(NoFunctionFake.Failure, refused.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_name_that_could_be_an_address_is_refused_as_both()
    {
        await using var server = await FakeServer.StartAsync(new NoFunctionFake(new DescribeAddressReply
        {
            Success = true,
            Address = "0000dead",
            MemoryBlock = ".text",
            CodeUnit = "undefined",
            CodeUnitStart = "0000dead",
        }));

        var refused = await Assert.ThrowsAsync<McpException>(
            () => CodeTools.FunctionOf(server.Client, default, "dead", full: false, offset: 0, Ct));

        Assert.StartsWith("no function is named 'dead', and no function holds 0000dead", refused.Message, StringComparison.Ordinal);
    }

    // "no function found at name" of a name imports hands out sent the reader away from the two tools that take the import.
    [Fact]
    public async Task An_imports_name_is_refused_with_its_library_and_xref_address()
    {
        await using var server = await FakeServer.StartAsync(new ImportNamesFake(
            Import("other_fn", "LIB.dll", 1), Import("imported_fn", "LIB.dll", 2), Import("a_global", "LIB.dll", 3, isFunction: false)));

        foreach (var read in NameReads(server.Client, "imported_fn"))
        {
            var refused = await Assert.ThrowsAsync<McpException>(read);
            Assert.Equal(
                "no function of this program is named 'imported_fn', and an import is: from LIB.dll, at EXTERNAL:00000002. " +
                "Its code is not in this program: give that address, its xref_address, to call_graph or call_arguments for its callers, or the name to anchors.",
                refused.Message);
        }
        foreach (var read in NameReads(server.Client, "a_global"))
        {
            var refused = await Assert.ThrowsAsync<McpException>(read);
            Assert.Equal(
                "no function of this program is named 'a_global', and an import is: from LIB.dll, at EXTERNAL:00000003. " +
                "Ghidra made no function of it, so no call edge reaches it: xrefs on that address, or anchors on the name, lists what refers to it.",
                refused.Message);
        }
        // The control: a part of an import's name is nobody's, and keeps what the engine said.
        foreach (var read in NameReads(server.Client, "imported"))
        {
            var refused = await Assert.ThrowsAsync<GhidraException>(read);
            Assert.Contains("no function found at name imported", refused.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Several_imports_of_one_name_are_each_named_in_the_refusal()
    {
        await using var server = await FakeServer.StartAsync(new ImportNamesFake(
            Import("shared", "A.dll", 1), Import("shared", "B.dll", 2, isFunction: false), Import("other", "B.dll", 3)));

        var refused = await Assert.ThrowsAsync<McpException>(
            () => GraphTools.CallGraphOf(server.Client, "shared", "up", depth: null, target: null, offset: 0, limit: 100, Ct));

        Assert.Equal(
            "no function of this program is named 'shared', and 2 imports are: from A.dll, at EXTERNAL:00000001; from B.dll, at EXTERNAL:00000002, no function. " +
            "Their code is not in this program: give the address of one, its xref_address, to call_graph or call_arguments for its callers, or the name to anchors. " +
            "Ghidra made no function of one marked so, so no call edge reaches it: xrefs on its address, or anchors on the name, lists what refers to it.",
            refused.Message);

        // Twenty are named, as a path search names them, and the rest are counted.
        await using var crowded = await FakeServer.StartAsync(new ImportNamesFake([.. Enumerable.Range(1, 22).Select(i => Import("shared", $"L{i}.dll", i))]));
        var cut = await Assert.ThrowsAsync<McpException>(
            () => GraphTools.CallGraphOf(crowded.Client, "shared", "up", depth: null, target: null, offset: 0, limit: 100, Ct));
        Assert.Contains("22 imports are: from L1.dll", cut.Message, StringComparison.Ordinal);
        Assert.Contains("from L20.dll, at EXTERNAL:00000014 and 2 more, which imports shows. ", cut.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("L21.dll", cut.Message, StringComparison.Ordinal);
    }

    // The refusal sent on to call_graph and call_arguments whatever the imports were, and both refuse one that is no function.
    [Fact]
    public async Task Several_imports_of_one_name_and_none_a_function_are_not_sent_where_they_are_refused()
    {
        await using var server = await FakeServer.StartAsync(new ImportNamesFake(
            Import("shared", "A.dll", 1, isFunction: false), Import("shared", "B.dll", 2, isFunction: false), Import("other", "B.dll", 3)));

        foreach (var read in NameReads(server.Client, "shared"))
        {
            var refused = await Assert.ThrowsAsync<McpException>(read);
            Assert.Equal(
                "no function of this program is named 'shared', and 2 imports are: from A.dll, at EXTERNAL:00000001, no function; from B.dll, at EXTERNAL:00000002, no function. " +
                "Ghidra made no function of one marked so, so no call edge reaches it: xrefs on its address, or anchors on the name, lists what refers to it.",
                refused.Message);
        }

        // Nor where the one that is a function is past the twenty named, and no address in the refusal is its own.
        await using var crowded = await FakeServer.StartAsync(
            new ImportNamesFake([.. Enumerable.Range(1, 21).Select(i => Import("shared", $"L{i}.dll", i, isFunction: i == 21))]));
        var cut = await Assert.ThrowsAsync<McpException>(NameReads(crowded.Client, "shared")[0]);
        Assert.Contains(" and 1 more, which imports shows. Ghidra made no function of one marked so", cut.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("call_graph", cut.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("call_arguments", cut.Message, StringComparison.Ordinal);
    }

    private static ImportInfo Import(string name, string library, int number, bool isFunction = true) =>
        new() { Name = name, Library = library, ExternalAddress = $"EXTERNAL:{number:x8}", IsFunction = isFunction };

    // The six tools that take a function's name, function in both of its readings.
    private static Func<Task<object>>[] NameReads(GhidraClient client, string name) =>
    [
        .. Reads(client, name),
        () => CodeTools.CallsOf(client, name, Ct),
        () => GraphTools.CallArgumentsOf(client, default, name, offset: 0, limit: 0, Ct),
        () => GraphTools.FieldAccessOf(client, default, null, null, [name], fieldSize: 1, offset: 0, limit: 0, Ct),
    ];

    private static Func<Task<object>>[] Reads(GhidraClient client, string address) =>
    [
        () => CodeTools.FunctionOf(client, default, address, full: false, offset: 0, Ct),
        () => CodeTools.DecompileOf(client, default, address, offset: 0, Ct),
        () => GraphTools.FingerprintOf(client, address, Ct),
        () => GraphTools.CallGraphOf(client, address, "down", depth: null, target: null, offset: 0, limit: 100, Ct),
    ];

    [Fact]
    public async Task A_listed_caller_needs_no_caveat()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var reply = await CodeTools.FunctionOf(server.Client, default, "0x1000", full: true, offset: 0, Ct);

        Assert.Equal(["caller_a"], (IEnumerable<string>)ToolReply.Field(reply, "callers")!);
        Assert.Null(ToolReply.Field(reply, "callers_scope"));
    }

    // Each place named costs a call, so a function that calls many pays for the first hundred and says the rest are
    // unnamed, rather than paying for all or dropping names without a word.
    [Fact]
    public async Task Calls_detail_names_the_first_hundred_places_and_says_the_rest_are_unnamed()
    {
        await using var server = await FakeServer.StartAsync<ManyCalleesFake>();

        var reply = await CodeTools.CallsOf(server.Client, "0x1000", Ct);

        var calls = ((System.Collections.IEnumerable)ToolReply.Field(reply, "calls")!).Cast<object>().ToList();
        Assert.Equal(ManyCalleesFake.Callees, calls.Count);
        Assert.Equal(CodeTools.NamedPlacesAtMost, calls.Count(c => ToolReply.Field(c, "name") is not null));
        Assert.Null(ToolReply.Field(calls[^1], "name"));
        Assert.Equal(CodeTools.NamedPlacesAtMost, ManyCalleesFake.SymbolLookups);
        Assert.Contains($"{ManyCalleesFake.Callees} places", (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
    }

    // A place the server cannot read as an address loses the one field, as it does its name, and not the reply.
    [Fact]
    public async Task A_callee_nothing_is_known_of_has_no_code_unit()
    {
        await using var server = await FakeServer.StartAsync<HalfDescribedFake>();

        var function = await CodeTools.CallsOf(server.Client, HalfDescribedFake.Caller, Ct);
        Assert.Equal(
            [$"{HalfDescribedFake.Described} data", $"{HalfDescribedFake.Undescribed} "],
            ((IEnumerable<object>)ToolReply.Field(function, "calls")!).Select(row => $"{ToolReply.Field(row, "to")} {ToolReply.Field(row, "code_unit")}"));

        var graph = await GraphTools.CallGraphOf(server.Client, HalfDescribedFake.Caller, "down", depth: null, target: null, offset: 0, limit: 100, Ct);
        Assert.Equal(
            [$"{HalfDescribedFake.Described} data", $"{HalfDescribedFake.Undescribed} "],
            ToolReply.Items(graph).Select(row => $"{ToolReply.Field(row, "to_entry")} {ToolReply.Field(row, "to_code_unit")}"));
    }
}

/// <summary>A function with two calls into data, where the server can say of one place alone what is there.</summary>
internal sealed class HalfDescribedFake : CurrentWireFake
{
    public const string Caller = "00001000";
    public const string Described = "00002000";
    public const string Undescribed = "00003000";

    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply { Success = true, Function = new Protocol.FunctionDetail { Name = "fn", EntryAddress = Caller } });

    public override Task<ReferencesReply> GetFunctionReferences(ReferencesRequest request, ServerCallContext context) =>
        Task.FromResult(new ReferencesReply
        {
            Success = true,
            References =
            {
                new Reference { FromAddress = Caller, ToAddress = Described, ReferenceType = "COMPUTED_CALL", IsCall = true },
                new Reference { FromAddress = "00001002", ToAddress = Undescribed, ReferenceType = "COMPUTED_CALL", IsCall = true },
            },
        });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply { Success = true });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions =
            {
                new FunctionInfo { Name = "fn", EntryAddress = Caller, Calls = { "a", "b" }, CallEntries = { Described, Undescribed } },
                new FunctionInfo { Name = "a", EntryAddress = Described },
                new FunctionInfo { Name = "b", EntryAddress = Undescribed },
            },
        });

    public override Task<DescribeAddressReply> DescribeAddress(DescribeAddressRequest request, ServerCallContext context) =>
        Task.FromResult(request.Address == Described
            ? new DescribeAddressReply { Success = true, Address = Described, MemoryBlock = ".text", CodeUnit = "data", CodeUnitStart = Described }
            : new DescribeAddressReply { Success = false, Error = "bad address" });
}

/// <summary>A function that calls more places than <c>calls</c> names, each by its own address.</summary>
internal sealed class ManyCalleesFake : CurrentWireFake
{
    public const int Callees = CodeTools.NamedPlacesAtMost + 1;

    private static int _symbolLookups;

    public static int SymbolLookups => Volatile.Read(ref _symbolLookups);

    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(request.Name.Length > 0
            ? new FunctionDetailReply { Success = false, Error = "no function found at name " + request.Name }
            : new FunctionDetailReply
            {
                Success = true,
                Function = new Protocol.FunctionDetail { Name = "fn", EntryAddress = "00001000", Signature = "void fn(void)" },
            });

    public override Task<ReferencesReply> GetFunctionReferences(ReferencesRequest request, ServerCallContext context)
    {
        var reply = new ReferencesReply { Success = true };
        reply.References.Add(Enumerable.Range(0, Callees).Select(i => new Reference
        {
            FromAddress = $"{0x1000 + (i * 5):x8}",
            ToAddress = $"{0x8000 + (i * 0x10):x8}",
            ReferenceType = "UNCONDITIONAL_CALL",
            IsCall = true,
        }));
        return Task.FromResult(reply);
    }

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply { Success = true });

    public override Task<ListSymbolsReply> GetSymbolsAt(SymbolsAtRequest request, ServerCallContext context)
    {
        Interlocked.Increment(ref _symbolLookups);
        var reply = new ListSymbolsReply { Success = true };
        reply.Symbols.Add(new Protocol.GhidraSymbol { Name = "f_" + request.Address, Address = request.Address, IsPrimary = true });
        return Task.FromResult(reply);
    }
}

/// <summary>The engine's answer to a name two functions have: failure, and every entry it could have meant.</summary>
internal sealed class AmbiguousNameFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public static readonly string[] Entries = ["00001000", "00002000"];

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(request.Name.Length > 0
            ? new FunctionDetailReply { Success = false, Error = "shared", AmbiguousEntries = { Entries } }
            : new FunctionDetailReply
            {
                Success = true,
                Function = new Protocol.FunctionDetail { Name = "at_that_address", EntryAddress = request.Address },
            });

    public override Task<DecompileReply> DecompileFunction(DecompileRequest request, ServerCallContext context) =>
        Task.FromResult(new DecompileReply { Success = true, CCode = "the wrong function", EntryAddress = request.Address });
}

/// <summary>No function anywhere, as the engine refuses one, and an address described as the test says.</summary>
internal sealed class NoFunctionFake(DescribeAddressReply described) : CurrentWireFake
{
    public const string Asked = "00004000";
    public const string Failure = "no function found at address";

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply { Success = false, Error = Failure + " " + request.Address });

    public override Task<DescribeAddressReply> DescribeAddress(DescribeAddressRequest request, ServerCallContext context) =>
        Task.FromResult(described);
}

/// <summary>A program no function of which has any name asked for, with the imports the test gives.</summary>
internal sealed class ImportNamesFake(params ImportInfo[] imports) : CurrentWireFake
{
    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply { Success = false, Error = "no function found at name " + request.Name });

    public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListImportsReply { Success = true, Imports = { imports } });
}

/// <summary>No name finds anything here, and any address finds one function, as the engine answers both.</summary>
internal sealed class AddressOnlyFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public const string Entry = "00001000";

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(request.Name.Length > 0
            ? new FunctionDetailReply { Success = false, Error = "no function found at name " + request.Name }
            : new FunctionDetailReply
            {
                Success = true,
                Function = new Protocol.FunctionDetail { Name = "fn", EntryAddress = Entry, Signature = "void fn(void)" },
            });

    public override Task<DecompileReply> DecompileFunction(DecompileRequest request, ServerCallContext context) =>
        Task.FromResult(new DecompileReply { Success = request.Address == Entry, EntryAddress = request.Address });
}

/// <summary>
/// An import, a loader's placeholder for it and a stub that forwards to it, each decompiled as the engine
/// does: the import fails with an internal error, and the placeholder succeeds with a body that is no code.
/// </summary>
internal sealed class ImportedCodeFake : CurrentWireFake
{
    public const string Import = "EXTERNAL:00000001";
    public const string Placeholder = "00003000";
    public const string Stub = "00002000";

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(request.Name.Length > 0
            ? new FunctionDetailReply { Success = false, Error = "no function found at name " + request.Name }
            : new FunctionDetailReply { Success = true, Function = At(request.Address.Replace("0x", "", StringComparison.Ordinal)) });

    private static Protocol.FunctionDetail At(string address) => address switch
    {
        Import => new Protocol.FunctionDetail { Name = "imported_fn", EntryAddress = Import },
        Placeholder => new Protocol.FunctionDetail { Name = "imported_fn", EntryAddress = Placeholder, ThunkTargetEntry = Import },
        _ => new Protocol.FunctionDetail { Name = "stub", EntryAddress = Stub, ThunkTargetEntry = Import },
    };

    public override Task<DecompileReply> DecompileFunction(DecompileRequest request, ServerCallContext context) =>
        Task.FromResult(request.Address == Import
            ? new DecompileReply { Success = false, Error = "Exception while decompiling: java.lang.IllegalArgumentException" }
            : new DecompileReply { Success = true, EntryAddress = request.Address, CCode = "void f(void) { halt_baddata(); }" });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions = { new FunctionInfo { Name = "stub", EntryAddress = Stub, IsThunk = true, ThunkTargetEntry = Import } },
        });
}

/// <summary>A function whose decompile comes back as a failure, the way the engine reports one: returned, not thrown.</summary>
internal sealed class FailedDecompileFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public const string Reason = "decompiler gave up on this one";

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail
            {
                Name = "fn",
                EntryAddress = "00001000",
                Signature = "int fn(int p)",
                ReturnType = "int",
                Callers = { "caller_a" },
            },
        });

    public override Task<DecompileReply> DecompileFunction(DecompileRequest request, ServerCallContext context) =>
        Task.FromResult(new DecompileReply { Success = false, Error = Reason, EntryAddress = "00001000" });
}

/// <summary>
/// Two functions named "dup", as two in different namespaces can be. Asked by name, the engine answers
/// with the first in address order; the one under test is the second, with no callers.
/// </summary>
internal sealed class SharedNameFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public const string SecondEntry = "00002000";
    public const string SecondCode = "int second(void) { return 2; }\n";
    public const ulong SecondSize = 6;

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(Second());

    public override Task<DecompileReply> DecompileFunction(DecompileRequest request, ServerCallContext context) =>
        Task.FromResult(request.Address == SecondEntry
            ? new DecompileReply { Success = true, CCode = SecondCode, EntryAddress = SecondEntry }
            : new DecompileReply { Success = true, CCode = "int first(void) { return 1; }\n", EntryAddress = "00001000" });

    private static FunctionDetailReply Second() => new()
    {
        Success = true,
        Function = new Protocol.FunctionDetail { Name = "dup", EntryAddress = SecondEntry, Signature = "int dup(void)", Size = SecondSize },
    };

    internal sealed class NoDecompile : CurrentWireFake
    {
        public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
            Task.FromResult(new FlowGapsReply { Success = true });

        public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
            Task.FromResult(Second());
    }
}
