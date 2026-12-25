using System.Globalization;
using Const24.GhidraSharp.Protocol;
using Google.Protobuf;
using Grpc.Core;
using Grpc.Core.Interceptors;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests;

/// <summary>
/// What every fake stands on: a server of this client's wire, which a client asks for before its first call, and one that
/// takes passes. A fake that answers <c>Ping</c> itself says the revision too, and one that is to be refused says another.
/// </summary>
internal abstract class CurrentWireFake : ProtoSvc.GhidraSharpServiceBase
{
    /// <summary>The passes opened on this fake. A fake given as an instance has one; one made for each call holds none open.</summary>
    public FakePasses Passes { get; } = new();

    public override Task<PingReply> Ping(PingRequest request, ServerCallContext context) =>
        Task.FromResult(new PingReply { Message = "pong", WireRevision = GhidraClient.WireRevision });

    public override Task BeginPass(BeginPassRequest request, IServerStreamWriter<BeginPassReply> responseStream, ServerCallContext context) =>
        Passes.HoldAsync(responseStream, context.CancellationToken);

    public override Task<EndPassReply> EndPass(EndPassRequest request, ServerCallContext context)
    {
        Passes.End(request.Pass, request.Keep ? FakePasses.Kept : FakePasses.RolledBack);
        return Task.FromResult(new EndPassReply { Success = true });
    }
}

/// <summary>
/// The passes of a fake server, with the open one's id and how each ended. Beside the service it is an interceptor that
/// refuses a call an open pass's caller made without its id: the real server holds such a call until the pass ends, which
/// in one caller is for ever, and a refusal fails the test at the call that missed.
/// </summary>
internal sealed class FakePasses : Interceptor
{
    public const string Kept = "kept";
    public const string RolledBack = "rolled back";
    public const string Left = "left by its client";

    private readonly Lock _gate = new();
    private readonly TaskCompletionSource _over = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<string> _ended = [];
    private readonly List<string> _calls = [];
    private (string Id, TaskCompletionSource Ended)? _open;
    private int _begun;

    /// <summary>Done once a pass has ended.</summary>
    public Task Over => _over.Task;

    /// <summary>How each pass ended, in order: <see cref="Kept"/>, <see cref="RolledBack"/> or <see cref="Left"/>.</summary>
    public IReadOnlyList<string> Ended
    {
        get
        {
            lock (_gate)
            {
                return [.. _ended];
            }
        }
    }

    /// <summary>The calls made in a pass, by method, in order.</summary>
    public IReadOnlyList<string> Calls
    {
        get
        {
            lock (_gate)
            {
                return [.. _calls];
            }
        }
    }

    public async Task HoldAsync(IServerStreamWriter<BeginPassReply> stream, CancellationToken gone)
    {
        var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        string id;
        lock (_gate)
        {
            id = $"pass-{++_begun}";
            _open = (id, ended);
        }
        await using var left = gone.Register(() => End(id, Left));
        await stream.WriteAsync(new BeginPassReply { Success = true, Pass = id }, CancellationToken.None);
        await ended.Task;
    }

    public void End(string pass, string how)
    {
        lock (_gate)
        {
            if (_open is not { } open || open.Id != pass)
            {
                if (how != Left)
                {
                    throw new RpcException(new Status(StatusCode.FailedPrecondition, $"no pass {pass} is open"));
                }
                return;
            }
            _open = null;
            _ended.Add(how);
            open.Ended.SetResult();
            _over.TrySetResult();
        }
    }

    public override Task<TResponse> UnaryServerHandler<TRequest, TResponse>(
        TRequest request, ServerCallContext context, UnaryServerMethod<TRequest, TResponse> continuation)
    {
        InItsTurn(context);
        return continuation(request, context);
    }

    public override Task ServerStreamingServerHandler<TRequest, TResponse>(
        TRequest request, IServerStreamWriter<TResponse> responseStream, ServerCallContext context, ServerStreamingServerMethod<TRequest, TResponse> continuation)
    {
        InItsTurn(context);
        return continuation(request, responseStream, context);
    }

    private void InItsTurn(ServerCallContext context)
    {
        var method = context.Method[(context.Method.LastIndexOf('/') + 1)..];
        if (method is "Ping" or "EndPass")
        {
            return;
        }
        var pass = context.RequestHeaders.GetValue("ghidrasharp-pass");
        lock (_gate)
        {
            if (pass != _open?.Id)
            {
                throw new RpcException(new Status(
                    StatusCode.FailedPrecondition, $"{method} was sent with {pass ?? "no pass"} while {_open?.Id ?? "none"} is open"));
            }
            if (pass is not null)
            {
                _calls.Add(method);
            }
        }
    }
}

/// <summary>A server whose flow records have a gap of every kind, each count a number of its own.</summary>
internal sealed class EveryFlowGapFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context)
    {
        var reply = new FlowGapsReply
        {
            Success = true,
            UnresolvedComputedJumps = 1,
            UnresolvedComputedJumpSamples = { "00003000" },
            UnresolvedCallSites = (uint)request.Addresses.Count,
            UnresolvedCallSiteSamples = { "00003010" },
            UnattributedCallRefs = 3,
            UndecodableFlowTargets = 4,
            UndecodableFlowSamples = { "00001000", "00001010" },
            UndecodableFillTargets = 5,
            DecodedUnderContext = { new Protocol.ContextDecodes { Field = "TMode", Value = 1, FlowTargets = 6 } },
            FlowsIntoInstructions = 7,
            FlowsIntoInstructionSamples = { "00001021" },
            MisalignedInstructions = 8,
            MisalignedInstructionSamples = { "00002001" },
            InstructionAlignment = 2,
            CallsIntoNoFunction = 9,
            CallsIntoNoFunctionSamples = { "00002012" },
            ContextTriedTargets = 10,
            InstructionsOutsideFunctions = 11,
            RunsOutsideFunctions = 12,
            RunsOutsideFunctionsSamples = { "00002020", "00002040" },
        };
        reply.DecodedByVariants.AddRange(request.LanguageIds.Select(id => new Protocol.VariantDecodes { LanguageId = id, FlowTargets = 0 }));
        return Task.FromResult(reply);
    }
}

/// <summary>
/// A fake server returning known, canned data for every RPC. The contract tests
/// assert that <see cref="GhidraClient"/> maps these wire values to the right
/// public records.
/// </summary>
internal sealed class HappyFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<PingReply> Ping(PingRequest request, ServerCallContext context) =>
        Task.FromResult(new PingReply { Message = "pong", GhidraVersion = "test-version", ServerVersion = "test-server", WireRevision = GhidraClient.WireRevision });

    /// <summary>The last open as it was sent.</summary>
    public OpenProgramRequest? Opened { get; private set; }

    public override Task<OpenProgramReply> OpenProgram(OpenProgramRequest request, ServerCallContext context)
    {
        Opened = request;
        var reply = new OpenProgramReply
        {
            Success = true,
            ProgramName = "prog.bin",
            LanguageId = "Toy:LE:32:default",
            CompilerSpec = "toycc",
            ImageBase = 0x1000,
            FunctionCount = 7,
            Analyzed = false,
            FunctionsBeforeAnalysis = 7,
            PathInProject = request.ProjectPath.Length == 0 ? "" : "/older/prog.bin",
        };
        // Only on an open with no project, which the MCP server never makes: it refuses a program that has these.
        if (request.ProjectPath.Length == 0)
        {
            reply.DisplacedBlocks.Add(new Protocol.DisplacedBlock { Name = "STM0", Address = "70000000", DefinedAddress = "f0000000" });
            reply.DisplacedEntryPoints.Add(new Protocol.DisplacedEntryPoint { Label = "Reset", Address = "00010000", DefinedAddress = "00000000" });
        }
        return Task.FromResult(reply);
    }

    /// <summary>The last import as it was sent.</summary>
    public CreateProjectRequest? Created { get; private set; }

    public override Task<OpenProgramReply> CreateProject(CreateProjectRequest request, ServerCallContext context)
    {
        Created = request;
        return Task.FromResult(new OpenProgramReply
        {
            Success = true,
            ProgramName = "created.bin",
            LanguageId = "Toy:LE:32:default",
            CompilerSpec = "toycc",
            ImageBase = 0x2000,
            FunctionCount = 3,
            Analyzed = true,
            FunctionsBeforeAnalysis = 1,
        });
    }

    public override Task<DecompileReply> DecompileFunction(DecompileRequest request, ServerCallContext context) =>
        Task.FromResult(request.AsEntry
            ? new DecompileReply
            {
                Success = true,
                CCode = "int f(void) { return 1; }\n",
                Signature = "int f(void)",
                EntryAddress = request.Address,
                NoFunction = true,
            }
            : new DecompileReply
            {
                Success = true,
                CCode = "void fn(void) { return; }\n",
                Signature = "void fn(void)",
                EntryAddress = "00001000",
            });

    /// <summary>The last flow body as it was asked for.</summary>
    public FlowBodyRequest? FlowBodyAsked { get; private set; }

    public override Task<FlowBodyReply> GetFlowBody(FlowBodyRequest request, ServerCallContext context)
    {
        FlowBodyAsked = request;
        if (request.Address == "00001000")
        {
            return Task.FromResult(new FlowBodyReply { Success = true, HeldBy = "00001000" });
        }
        return Task.FromResult(new FlowBodyReply
        {
            Success = true,
            Entry = "00002000",
            Body = { new Protocol.AddressRange { Start = "00002000", End = "00002005" }, new Protocol.AddressRange { Start = "00002010", End = "00002011" } },
            Size = 8,
            Instructions =
            {
                new Protocol.Instruction
                {
                    Address = "00002000",
                    Mnemonic = "bsr",
                    Representation = "bsr 0x00003000",
                    RawBytes = ByteString.CopyFrom(0xB7, 0xFE),
                    Length = 2,
                    MaskedRepresentation = "bsr ADDR",
                    Operands = { new ListingOperand { Text = "0x00003000", IsAddress = true, FlowTarget = true, MaskedText = "ADDR" } },
                },
                new Protocol.Instruction
                {
                    Address = "00002010", Mnemonic = "rts", Representation = "rts", RawBytes = ByteString.CopyFrom(0x00, 0x0B), Length = 2, MaskedRepresentation = "rts",
                },
            },
            DecodedInstructions = 1,
            Calls = { "helper", "FUN_00004000" },
            CallEntries = { "00003000", "00004000" },
            Truncated = request.MaxInstructions == 2,
            DecodingStopped = { new Protocol.DecodingStop { Address = "00002012", Reason = "Unable to resolve constructor" } },
        });
    }

    /// <summary>The last decode as it was sent.</summary>
    public DecodeInstructionsRequest? Decoded { get; private set; }

    public override Task<DecodeInstructionsReply> DecodeInstructions(DecodeInstructionsRequest request, ServerCallContext context)
    {
        Decoded = request;
        var reply = new DecodeInstructionsReply
        {
            Success = true,
            LanguageId = request.LanguageId.Length > 0 ? request.LanguageId : "SuperH:BE:32:SH-2",
            StoppedAt = "00001004",
            StopReason = "undecodable",
        };
        reply.Instructions.Add(new Protocol.DecodedInstruction
        {
            Address = request.Address,
            Mnemonic = "mov",
            Representation = "mov #0x1,r0",
            RawBytes = ByteString.CopyFrom(0xE0, 0x01),
            Flow = "FALL_THROUGH",
            InListing = "same",
        });
        reply.Instructions.Add(new Protocol.DecodedInstruction
        {
            Address = "00001002",
            Mnemonic = "fadd",
            Representation = "fadd fr2,fr1",
            RawBytes = ByteString.CopyFrom(0xF1, 0x20),
            Flow = "FALL_THROUGH",
            InListing = "undefined",
        });
        return Task.FromResult(reply);
    }

    public override async Task DecompileFunctions(DecompileFunctionsRequest request,
        IServerStreamWriter<DecompileReply> responseStream, ServerCallContext context)
    {
        await responseStream.WriteAsync(new DecompileReply
        { Success = true, CCode = "a\n", Signature = "void a(void)", EntryAddress = "00001000" });
        await responseStream.WriteAsync(new DecompileReply
        { Success = true, CCode = "b\n", Signature = "void b(void)", EntryAddress = "00002000" });
    }

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context)
    {
        var reply = new ListFunctionsReply { Success = true };
        reply.Functions.Add(new FunctionInfo
        {
            Name = "fn1",
            EntryAddress = "00001000",
            Size = 20,
            ParameterCount = 2,
            IsThunk = false,
            Calls = { "callee_a", "callee_b" },
            CallEntries = { "00002000", "EXTERNAL:00000001" },
        });
        return Task.FromResult(reply);
    }

    public override Task<DescribeAddressReply> DescribeAddress(DescribeAddressRequest request, ServerCallContext context) =>
        Task.FromResult(new DescribeAddressReply
        {
            Success = true,
            Address = "00001008",
            MemoryBlock = ".text",
            FunctionName = "fn1",
            FunctionEntry = "00001000",
            CodeUnit = "instruction",
            CodeUnitStart = "00001006",
            LastAddress = request.Length > 0 ? $"the last of {request.Length}" : "",
        });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail
            {
                Name = "fn1",
                EntryAddress = "00001000",
                Signature = "int fn1(int p)",
                ReturnType = "int",
                CallingConvention = "__stdcall",
                NoReturn = false,
                Varargs = false,
                Inline = false,
                Size = 20,
                Parameters = { new Variable { Name = "p", DataType = "int", Storage = "r4:4" } },
                LocalVariables = { new Variable { Name = "x", DataType = "int", Storage = "Stack[-0x8]:4" } },
                Callers = { "caller_a" },
            },
        });

    private static ReferencesReply Refs()
    {
        var reply = new ReferencesReply { Success = true };
        reply.References.Add(new Reference
        {
            FromAddress = "00001100",
            ToAddress = "00001000",
            ReferenceType = "UNCONDITIONAL_CALL",
            IsCall = true,
            IsJump = false,
            IsData = false,
            OperandIndex = 0,
            IsPrimary = true,
        });
        return reply;
    }

    public override Task<ReferencesReply> GetReferencesTo(ReferencesRequest request, ServerCallContext context) =>
        Task.FromResult(Refs());

    public override Task<ReferencesReply> GetReferencesFrom(ReferencesRequest request, ServerCallContext context) =>
        Task.FromResult(Refs());

    public override Task<ReferencesReply> GetFunctionReferences(ReferencesRequest request, ServerCallContext context) =>
        Task.FromResult(Refs());

    // The direction, limit and skip come back as the continuation, so a test sees the request carried them.
    public override Task<ListReferencesReply> ListReferences(ListReferencesRequest request, ServerCallContext context)
    {
        var reply = new ListReferencesReply
        {
            Success = true,
            NextStart = $"{request.Direction}:{request.Limit}",
            NextSkip = request.Skip + 1,
        };
        reply.References.Add(Refs().References[0]);
        reply.References.Add(new Reference
        {
            FromAddress = request.Start,
            ToAddress = request.End,
            ReferenceType = "COMPUTED_CALL",
            IsCall = true,
            OperandIndex = 0,
            IsPrimary = true,
            TailCall = true,
        });
        return Task.FromResult(reply);
    }

    public override Task<UndefinedCodeReply> FindUndefinedCode(UndefinedCodeRequest request, ServerCallContext context) =>
        Task.FromResult(new UndefinedCodeReply
        {
            Success = true,
            Runs =
            {
                new Protocol.UndefinedCodeRun { Address = request.Start, Length = request.MinInstructions, Instructions = request.Limit, EndsWith = "return" },
                new Protocol.UndefinedCodeRun { Address = request.End, Length = 6, Instructions = 3, EndsWith = "computed_jump" },
            },
            NextStart = request.Limit == 0 ? "" : "00002340",
            Total = 3,
            Complete = request.Limit != 0,
            StoppedAt = request.CountAll ? "00002400" : "",
        });

    public override Task<InstructionCensusReply> GetInstructionCensus(InstructionCensusRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionCensusReply
        {
            Success = true,
            LanguageId = request.LanguageId.Length == 0 ? "SuperH:BE:32:SH-2" : request.LanguageId,
            Walk = request.Walk.Length == 0 ? "listing" : request.Walk,
            Alignment = 2,
            Instructions = 100,
            InstructionBytes = 200,
            UndecodableBytes = 3,
            FillBytes = 4,
            DataBytes = 5,
            MisalignedInstructions = 6,
            MnemonicsTotal = 7,
            Mnemonics = { new Protocol.CensusMnemonic { Mnemonic = request.Start, Count = request.ValueBits } },
            VariantOnlyInstructions = 8,
            VariantOnlyMnemonics = 9,
            VariantOnly = { new Protocol.CensusMnemonic { Mnemonic = request.End, Count = request.Limit, Samples = { "00002100", "00002180" } } },
            Loads = 10,
            LoadsWithoutValue = 11,
            ValueRangesTotal = 12,
            ValueRanges =
            {
                new Protocol.CensusValueRange
                {
                    Start = 0xFFFF0000,
                    End = 0xFFFFFFFF,
                    Loads = 13,
                    Samples = { new Protocol.CensusLoad { Address = "00002000", ReadAddress = "0000200c", Value = 0xFFFF8000, Size = 4 } },
                },
            },
            NextStart = request.Limit == 0 ? "" : "00003000",
        });

    public override Task<FlowGapSitesReply> ListFlowGapSites(FlowGapSitesRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapSitesReply
        {
            Success = true,
            Sites =
            {
                new Protocol.FlowGapSite
                {
                    Kind = string.Join('+', request.Kinds),
                    Address = request.Start,
                    FunctionEntry = "00002000",
                    FunctionName = "FUN_00002000",
                    Target = request.End,
                    TargetFunctionEntry = "00002080",
                    TargetFunctionName = "FUN_00002080",
                },
                new Protocol.FlowGapSite { Kind = "unresolved_computed_jump", Address = "00003000" },
            },
            NextStart = request.Limit == 0 ? "" : $"limit:{request.Limit}",
        });

    public override Task<ListDataItemsReply> ListDataItems(ListDataItemsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListDataItemsReply
        {
            Success = true,
            Items =
            {
                new Protocol.DataItem
                {
                    Address = request.Start,
                    DataType = request.DataType.Length > 0 ? request.DataType : "pointer",
                    Length = 4,
                    Value = request.End,
                    IsPointer = true,
                    PointerTarget = "00001000",
                    Defined = request.DataType.Length == 0,
                },
            },
            NextStart = $"limit:{request.Limit}",
        });

    // The search comes back in the match: the bounds as value and start, the width and stride in the function fields.
    public override Task<FindValuesReply> FindValues(FindValuesRequest request, ServerCallContext context) =>
        Task.FromResult(new FindValuesReply
        {
            Success = true,
            Matches =
            {
                new ValueMatch
                {
                    Address = request.Start,
                    Value = request.MaxValue,
                    Block = request.End,
                    FunctionName = $"size{request.ValueSize}",
                    FunctionEntry = $"align{request.Alignment}",
                    CodeUnit = "undefined",
                    CodeUnitStart = request.MinValue.ToString("x8", System.Globalization.CultureInfo.InvariantCulture),
                    RunCount = request.Runs ? 3u : 0u,
                    RunLast = request.Runs ? "00001008" : "",
                    Referrers =
                    {
                        new Protocol.ValueReferrer { FromAddress = "00002004", ReferenceType = "READ", FunctionName = "loader", FunctionEntry = "00002000" },
                        new Protocol.ValueReferrer { FromAddress = "00003000", ReferenceType = "DATA" },
                    },
                    ReferrerCount = 40,
                },
                new ValueMatch { Address = "00001010", Value = 7, Block = ".text", CodeUnit = "instruction", CodeUnitStart = "0000100e" },
            },
            NextStart = $"limit:{request.Limit}",
            SearchedBlocks = { new BlockExtent { Name = ".text", Start = "00001000", Size = 4096 } },
            SearchedBytes = 16,
            SkippedUninitialized = { new BlockExtent { Name = ".bss", Start = "00004000", Size = 32 } },
            SkippedNotLoaded = { new BlockExtent { Name = ".comment", Start = "OTHER:00000000", Size = 8 } },
            SkippedMapped = { new BlockExtent { Name = "view", Start = "view:00000000", Size = 4096 } },
        });

    public override Task<AckReply> CloseProgram(CloseProgramRequest request, ServerCallContext context) =>
        Task.FromResult(new AckReply { Success = true });

    private static ListSymbolsReply Symbols()
    {
        var reply = new ListSymbolsReply { Success = true };
        reply.Symbols.Add(new Protocol.GhidraSymbol
        {
            Name = "main",
            Address = "00001000",
            SymbolType = "Function",
            Source = "USER_DEFINED",
            IsPrimary = true,
            IsGlobal = true,
        });
        return reply;
    }

    public override Task<ListSymbolsReply> ListSymbols(ListSymbolsRequest request, ServerCallContext context) =>
        Task.FromResult(Symbols());

    public override Task<ListSymbolsReply> GetSymbolsAt(SymbolsAtRequest request, ServerCallContext context) =>
        Task.FromResult(Symbols());

    public override Task<RenameSymbolReply> RenameSymbol(RenameSymbolRequest request, ServerCallContext context) =>
        Task.FromResult(new RenameSymbolReply
        {
            Success = true,
            Address = request.Address,
            NewName = request.NewName,
            Replaced = "FUN_00001000",
        });

    private static DataReply Data() =>
        new()
        {
            Success = true,
            Data = new Protocol.DataItem
            {
                Address = "00003000",
                DataType = "float",
                Length = 4,
                Value = "1.5",
                IsPointer = false,
                PointerTarget = "",
                Defined = true,
            },
        };

    // A reading echoes the type it was asked for, so a test sees the request carried it.
    public override Task<DataReply> GetDataAt(DataAtRequest request, ServerCallContext context)
    {
        var reply = Data();
        if (request.DataType.Length > 0)
        {
            reply.Data.DataType = request.DataType;
            reply.Data.Value = "3FC00000h";
            reply.Data.Defined = false;
        }
        return Task.FromResult(reply);
    }

    public override Task<ApplyDataTypeReply> ApplyDataType(ApplyDataTypeRequest request, ServerCallContext context) =>
        Task.FromResult(request.DataType == "missing" ? new ApplyDataTypeReply { Error = "unknown data type: missing", UnknownType = true } : new ApplyDataTypeReply
        {
            Success = true,
            Data = Data().Data,
            Replaced = "undefined4",   // the analyzer-authored type this call displaces
            Resolved = "/MyStructs/Header",
            Displaced = "instruction",
        });

    public override Task<PreviewDataTypeReply> PreviewDataType(PreviewDataTypeRequest request, ServerCallContext context) =>
        Task.FromResult(request.DataType switch
        {
            "missing" => new PreviewDataTypeReply { Error = "unknown data type: missing", UnknownType = true },
            "held" => new PreviewDataTypeReply
            {
                Error = "Rec at 00002ff8 holds 8 of its 12 bytes",
                HeldShort = new Protocol.TakenData { Address = "00002ff8", DataType = "Rec", Length = 8, MadeOf = { "/Rec" } },
            },
            _ => new PreviewDataTypeReply
            {
                Success = true,
                Replaced = "undefined4",
                Displaced = "instruction",
                FirstInstruction = "00003002",
                Taken =
                {
                    new Protocol.TakenData { Address = "00003000", DataType = "undefined4", Length = 4 },
                    new Protocol.TakenData { Address = "00003004", DataType = "Hold[2]", Length = 24, MadeOf = { "/Hold", "/Rec" } },
                },
            },
        });

    public override Task<DataTypesReply> ListDataTypes(DataTypesRequest request, ServerCallContext context)
    {
        var reply = new DataTypesReply { Success = true };
        reply.DataTypes.Add(new DataTypeInfo
        { Name = "int", DisplayName = "int", Path = "/int", Kind = "BuiltIn", Length = 4 });
        return Task.FromResult(reply);
    }

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context)
    {
        var reply = new InstructionsReply { Success = true };
        reply.Instructions.Add(new Protocol.Instruction
        {
            Address = "00001000",
            Mnemonic = "mov",
            Representation = "mov r1,r2",
            RawBytes = ByteString.CopyFrom(0x12, 0x34),
            Length = 2,
            StackVariables =
            {
                new ListingStackVariable { FrameOffset = -8, Name = "local_8", Storage = "Stack[-0x8]:4" },
                new ListingStackVariable { FrameOffset = -0x14 },
            },
            Constants = { "0x10" },
            Operands =
            {
                new ListingOperand { Text = "r1", MaskedText = "r1" },
                new ListingOperand { Text = "0x1028", IsAddress = true, PcRelative = true, FlowTarget = true, SeparatorBefore = ",", MaskedText = "ADDR" },
            },
        });
        // A read with a count goes in address order, and this one starts two bytes short of its instruction.
        if (request.MaxInstructions > 0)
        {
            reply.SkippedBytes = 2;
        }
        return Task.FromResult(reply);
    }

    public override Task<InstructionDetailReply> GetInstructionDetail(InstructionDetailRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionDetailReply
        {
            Success = true,
            Instruction = new Protocol.InstructionDetail
            {
                Address = "00001000",
                Mnemonic = "mov",
                Representation = "mov r1,#0x10",
                RawBytes = ByteString.CopyFrom(0xAB, 0xCD),
                Length = 2,
                Operands =
                {
                    new Protocol.Operand { Index = 0, Representation = "r1", Type = "register", Register = "r1", HasScalar = false, Scalar = 0 },
                    new Protocol.Operand { Index = 1, Representation = "0x10", Type = "scalar", Register = "", HasScalar = true, Scalar = 16 },
                },
                Pcode =
                {
                    new Protocol.PcodeOp { Mnemonic = "COPY", Output = "(register, 0x4, 4)", Inputs = { "(const, 0x10, 4)" } },
                },
            },
        });

    public override Task<CommentsReply> GetComments(CommentsRequest request, ServerCallContext context) =>
        Task.FromResult(new CommentsReply
        {
            Success = true,
            Address = request.Address,
            Eol = "end of line",
            Pre = "before",
            Post = "",
            Plate = "banner",
            Repeatable = "",
        });

    // Two pages: the first names where the second starts, and the request's bounds come back in the rows.
    public override Task<ListCommentsReply> ListComments(ListCommentsRequest request, ServerCallContext context) =>
        Task.FromResult(request.Start == "00002000"
            ? new ListCommentsReply
            {
                Success = true,
                Comments = { new AddressComments { Address = "00002000", Plate = "the second page", Repeatable = "limit " + request.Limit } },
            }
            : new ListCommentsReply
            {
                Success = true,
                Comments =
                {
                    new AddressComments { Address = "00001000", Eol = "end of line", Pre = "before", Post = "after " + request.End },
                },
                NextStart = "00002000",
            });

    // A non-empty Replaced on purpose: an empty one is indistinguishable from the field not being
    // mapped at all, which is exactly the regression this pins.
    public override Task<MarkupAckReply> SetComment(SetCommentRequest request, ServerCallContext context) =>
        Task.FromResult(new MarkupAckReply { Success = true, Replaced = "the comment that was here" });

    public override Task<BookmarksReply> GetBookmarks(BookmarksRequest request, ServerCallContext context)
    {
        var reply = new BookmarksReply { Success = true };
        reply.Bookmarks.Add(new Bookmark
        { Address = "00001000", Type = "Note", Category = "cat", Comment = "interesting" });
        return Task.FromResult(reply);
    }

    public override Task<MarkupAckReply> SetBookmark(SetBookmarkRequest request, ServerCallContext context) =>
        Task.FromResult(new MarkupAckReply { Success = true, Replaced = "the note that was here" });

    public override Task<SaveProgramReply> SaveProgram(SaveProgramRequest request, ServerCallContext context) =>
        Task.FromResult(new SaveProgramReply { Success = true });

    public override Task<RunScriptReply> RunScript(RunScriptRequest request, ServerCallContext context) =>
        Task.FromResult(new RunScriptReply { Success = true, Stdout = "hello from script", Stderr = "" });

    public override Task<ReadBytesReply> ReadBytes(ReadBytesRequest request, ServerCallContext context) =>
#pragma warning disable IDE0230 // a u8 literal ("ޭ") would hide that the wire bytes are DE AD
        Task.FromResult(new ReadBytesReply { Success = true, Data = ByteString.CopyFrom(0xDE, 0xAD), Address = "00001000" });
#pragma warning restore IDE0230

    public override Task<ListLanguagesReply> ListLanguages(ListLanguagesRequest request, ServerCallContext context) =>
        Task.FromResult(new ListLanguagesReply
        {
            Success = true,
            Languages =
            {
                new LanguageDescriptor
                {
                    Id = "SuperH:BE:32:SH-2A", Processor = "SuperH", Endian = "big",
                    Size = 32, Variant = "SH-2A", Description = "SuperH SH-2A",
                    // Only when asked for, as the server compares only then.
                    NotDecoded =
                    {
                        request.CompareVariants
                            ? [new Protocol.VariantGap { LanguageId = "SuperH:BE:32:SH-2B", Encodings = 6436, Mnemonics = { "fabs", "fadd" } }]
                            : Array.Empty<Protocol.VariantGap>(),
                    },
                },
            },
        });

    public override Task<DefineFunctionReply> DefineFunction(DefineFunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new DefineFunctionReply
        {
            Success = true,
            Entry = "00002040",
            Name = request.Name,
            Body = { new Protocol.AddressRange { Start = "00002040", End = "00002045" } },
            InstructionCount = 3,
            CarvedFrom = "00002000",
            DecodingStopped = { new Protocol.DecodingStop { Address = "00002046", Reason = "Unable to resolve constructor at 00002046 (flow from 00002044)" } },
            InstructionSetBit = request.Address.EndsWith('1'),
            AlsoMade =
            {
                new Protocol.MadeFunction { Entry = "00002080", Name = "thunk_FUN_00002090", InstructionSetBit = true },
                new Protocol.MadeFunction { Entry = "00002090", Name = "FUN_00002090" },
            },
        });

    /// <summary>The last struct definition as it was asked for.</summary>
    public DefineStructRequest? StructAsked { get; private set; }

    public override Task<DefineStructReply> DefineStruct(DefineStructRequest request, ServerCallContext context)
    {
        StructAsked = request;
        return Task.FromResult(request.Replace
            ? new DefineStructReply
            {
                Success = true,
                Changed = true,
                DefinedTypes =
                {
                    new Protocol.DefinedType { Name = "Rec", Path = "/Rec", Kind = "Structure", Size = 6, Outcome = "replaced", Stood = "Structure of 4 bytes: 0 int a" },
                    new Protocol.DefinedType { Name = "RecT", Path = "/RecT", Kind = "TypeDef", Size = 6, Outcome = "created" },
                },
            }
            : new DefineStructReply
            {
                Success = true,
                Refusal = "differs",
                Reason = "a type of that name stands with another layout",
                DefinedTypes = { new Protocol.DefinedType { Name = "Rec", Path = "/Rec", Kind = "Structure", Size = 6, Outcome = "differs" } },
            });
    }

    /// <summary>The last table of pointers as it was asked for.</summary>
    public DefinePointedFunctionsRequest? PointedAsked { get; private set; }

    public override Task<DefinePointedFunctionsReply> DefinePointedFunctions(DefinePointedFunctionsRequest request, ServerCallContext context)
    {
        PointedAsked = request;
        return Task.FromResult(new DefinePointedFunctionsReply
        {
            Success = true,
            Changed = true,
            Pointers =
            {
                new Protocol.SeedOutcome
                {
                    Kind = "pointer", Address = "00001000", Outcome = "created", Name = "FUN_00002040", CarvedFrom = "00002000", Target = "00002040",
                    InstructionSetBit = true,
                    AlsoMade = { new Protocol.MadeFunction { Entry = "00002090", Name = "FUN_00002090", InstructionSetBit = true } },
                },
                new Protocol.SeedOutcome
                {
                    Kind = "pointer", Address = "00001004", Outcome = "failed", Reason = "null_pointer", Detail = "the pointer at 00001004 is 0, an unused slot",
                },
                new Protocol.SeedOutcome { Kind = "pointer", Address = "00001008", Outcome = "existing", Name = "main", Target = "00003000" },
            },
        });
    }

    public override Task<AnalyzeReply> Analyze(AnalyzeRequest request, ServerCallContext context) =>
        Task.FromResult(new AnalyzeReply
        {
            Success = true,
            Analyzers = { request.AnalyzerOptions.Select(o => new Protocol.AnalyzerOutcome { Name = o.Key, Enabled = o.Value, Status = "set" }) },
            FunctionsBefore = 3,
            FunctionsAfter = 5,
            InstructionsBefore = 40,
            InstructionsAfter = 52,
            ElapsedMs = 1234,
        });

    /// <summary>The alignment the last byte search was sent with.</summary>
    public uint AlignmentSearched { get; private set; }

    public override Task<FindBytesReply> FindBytes(FindBytesRequest request, ServerCallContext context)
    {
        AlignmentSearched = request.Alignment;
        var runs = request.Runs;
        return Task.FromResult(new FindBytesReply
        {
            Success = true,
            Matches =
            {
                new ByteMatch
                {
                    Address = "00001004", Block = ".text", FunctionName = "main", FunctionEntry = "00001000",
                    Bytes = ByteString.CopyFrom(1, 0xAB),
                    RunCount = runs ? 29u : 0u,
                    RunLast = runs ? "00001020" : "",
                },
            },
            NextStart = "00001010",
            SearchedBlocks = { new BlockExtent { Name = ".text", Start = "00001000", Size = 4096 } },
            SearchedBytes = 16,
            SkippedUninitialized = { new BlockExtent { Name = ".bss", Start = "00004000", Size = 32 } },
            SkippedNotLoaded = { new BlockExtent { Name = ".comment", Start = "OTHER:00000000", Size = 8 } },
            SkippedMapped = { new BlockExtent { Name = "view", Start = "view:00000000", Size = 4096 } },
        });
    }

    public override Task<ListMemoryBlocksReply> ListMemoryBlocks(ListMemoryBlocksRequest request, ServerCallContext context)
    {
        var reply = new ListMemoryBlocksReply { Success = true };
        reply.Blocks.Add(new MemoryBlockInfo
        {
            Name = ".text",
            Start = "00001000",
            End = "00001fff",
            Size = 4096,
            Initialized = true,
            Read = true,
            Write = false,
            Execute = true,
            Volatile = true,
        });
        return Task.FromResult(reply);
    }

    public override Task<FindStringsReply> FindStrings(FindStringsRequest request, ServerCallContext context)
    {
        // Truncated on purpose: a false here would not distinguish "mapped" from "left at default".
        var reply = new FindStringsReply
        {
            Success = true,
            Truncated = true,
            SearchedStrings = 7,
            BlocksWithoutStrings = { new BlockExtent { Name = ".rsrc", Start = "00005000", Size = 512 } },
        };
        reply.Strings.Add(new FoundStringInfo
        {
            Address = "00002000",
            Text = "config.ini",
            IsUnicode = false,
            XrefFrom = { "00001500" },
            Charset = "US-ASCII",
            Length = 11,
        });
        return Task.FromResult(reply);
    }

    public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context)
    {
        var reply = new ListImportsReply { Success = true };
        reply.Imports.Add(new ImportInfo
        {
            Name = "CryptDecrypt",
            Library = "KERNEL32.dll",
            ExternalAddress = "EXTERNAL:00000001",
            ResolvedAddress = "00002090",
            SlotAddress = "00402004",
            IsFunction = true,
            OriginalName = "",
            Ordinal = 0,
        });
        return Task.FromResult(reply);
    }

    public override Task<ListExportsReply> ListExports(ListExportsRequest request, ServerCallContext context)
    {
        var reply = new ListExportsReply { Success = true };
        reply.Exports.Add(new ExportInfo { Address = "00001000", Name = "start" });
        return Task.FromResult(reply);
    }

    public override Task<GetDataTypeReply> GetDataType(GetDataTypeRequest request, ServerCallContext context)
    {
        if (request.Name == "Color")
        {
            var e = new GetDataTypeReply { Success = true, Kind = "enum", Name = "Color", TotalLength = 4, IsSigned = false };
            e.EnumConstants.Add(new EnumConstant { Name = "RED", Value = 0, Comment = "" });
            e.EnumConstants.Add(new EnumConstant { Name = "GREEN", Value = 1, Comment = "the green one" });
            return Task.FromResult(e);
        }
        var s = new GetDataTypeReply { Success = true, Kind = "struct", Name = "Header", TotalLength = 8, IsSigned = false };
        s.Members.Add(new DataTypeMember { Ordinal = 0, Offset = 0, Length = 4, FieldName = "magic", DataType = "DWORD", Comment = "", IsBitfield = false });
        s.Members.Add(new DataTypeMember { Ordinal = 1, Offset = 4, Length = 4, FieldName = "size", DataType = "int", Comment = "byte count", IsBitfield = false });
        return Task.FromResult(s);
    }

    /// <summary>The project path the last listing was sent with.</summary>
    public string? ProjectListed { get; private set; }

    public override Task<ListProjectProgramsReply> ListProjectPrograms(ListProjectProgramsRequest request, ServerCallContext context)
    {
        ProjectListed = request.ProjectPath;
        var reply = new ListProjectProgramsReply { Success = true };
        reply.Programs.Add(new Protocol.ProjectProgram
        {
            Name = "tool.exe",
            Path = "/tool.exe",
            LanguageId = "x86:LE:32:default",
            Sha256 = new string('a', 64),
        });
        reply.Programs.Add(new Protocol.ProjectProgram { Name = "tool.exe", Path = "/older/tool.exe", LanguageId = "x86:LE:32:default", Sha256 = "" });
        return Task.FromResult(reply);
    }
}

/// <summary>Echoes the comment type the client sent (as the error), to verify the
/// <see cref="CommentType"/> enum → wire-string mapping in SetComment.</summary>
internal sealed class CapturingFake : CurrentWireFake
{
    public override Task<MarkupAckReply> SetComment(SetCommentRequest request, ServerCallContext context) =>
        Task.FromResult(new MarkupAckReply { Success = false, Error = request.Type });

    public override Task<MarkupAckReply> SetBookmark(SetBookmarkRequest request, ServerCallContext context) =>
        Task.FromResult(new MarkupAckReply
        {
            Success = false,
            Error = $"type={request.Type} category={request.Category} comment={request.Comment}",
        });
}

/// <summary>
/// Never answers. Signals that a call has arrived, then blocks until the caller cancels — so a test
/// can cancel a call that is genuinely in flight, which is the case that matters and the only one
/// that is deterministic (canceling before a call starts races the transport's own cancellation).
/// </summary>
internal sealed class BlockingFake : CurrentWireFake
{
    private static TaskCompletionSource _callArrived = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Completes once the server has a call in hand.</summary>
    public static Task CallArrived => _callArrived.Task;

    public static void Reset() => _callArrived = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public override async Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context)
    {
        _callArrived.TrySetResult();
        await Task.Delay(Timeout.Infinite, context.CancellationToken);
        return new ListFunctionsReply { Success = true };
    }
}

/// <summary>
/// Memory that ends. Serves bytes from a fixed buffer starting at 0x1000, at most
/// <see cref="ChunkLimit"/> per request, and fails outright once the address is past the end —
/// the way the real server behaves at a memory-block boundary.
/// </summary>
internal sealed class BoundedMemoryFake : CurrentWireFake
{
    public const int ChunkLimit = 4;
    // Enough for a read to need THREE requests: the cursor advance that a cumulative-offset bug
    // corrupts is the one computed after the second chunk, so a two-request read never consumes it.
    public const int Total = 16;
    private const ulong Base = 0x1000;

    public override Task<ReadBytesReply> ReadBytes(ReadBytesRequest request, ServerCallContext context)
    {
        var start = ulong.Parse(request.Address.AsSpan(request.Address.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? 2 : 0),
            NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        var offset = (int)(start - Base);
        if (offset is < 0 or >= Total)
        {
            return Task.FromResult(new ReadBytesReply { Success = false, Error = "bad address: " + request.Address });
        }
        var count = Math.Min(Math.Min(request.Length, ChunkLimit), Total - offset);
        var data = new byte[count];
        for (var i = 0; i < count; i++)
        {
            data[i] = (byte)(offset + i);   // each byte is its own offset, so a gap or a repeat shows up
        }
        return Task.FromResult(new ReadBytesReply
        {
            Success = true,
            Address = start.ToString("x8", CultureInfo.InvariantCulture),
            NextAddress = (start + (ulong)count).ToString("x8", CultureInfo.InvariantCulture),
            Data = Google.Protobuf.ByteString.CopyFrom(data),
        });
    }
}

/// <summary>A server older than the next-address field, whose chunk stops short of what was asked.</summary>
internal sealed class NoNextAddressFake : CurrentWireFake
{
    public override Task<ReadBytesReply> ReadBytes(ReadBytesRequest request, ServerCallContext context) =>
        Task.FromResult(new ReadBytesReply { Success = true, Address = request.Address, Data = Google.Protobuf.ByteString.CopyFrom(new byte[4]) });
}

/// <summary>Returns a ListFunctions reply well over the default 4 MB gRPC receive cap.</summary>
internal sealed class BigListFake : CurrentWireFake
{
    public const int Count = 5000;

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context)
    {
        var reply = new ListFunctionsReply { Success = true };
        var name = new string('x', 1000); // 5000 * ~1 KB ≈ 5 MB, exceeds the 4 MB default
        for (var i = 0; i < Count; i++)
        {
            reply.Functions.Add(new FunctionInfo { Name = name, EntryAddress = i.ToString("x8", CultureInfo.InvariantCulture) });
        }
        return Task.FromResult(reply);
    }
}

/// <summary>Overrides nothing — every RPC returns UNIMPLEMENTED, like a server older than
/// the client. Exercises the version-skew error path.</summary>
internal sealed class BareFake : CurrentWireFake
{
}

/// <summary>A fake that fails every RPC with the same error, to exercise the client's
/// error mapping across the whole surface.</summary>
internal sealed class FailingFake : CurrentWireFake
{
    private const string Boom = "boom";

    public override Task<OpenProgramReply> OpenProgram(OpenProgramRequest request, ServerCallContext context) =>
        Task.FromResult(new OpenProgramReply { Success = false, Error = Boom });

    public override Task<OpenProgramReply> CreateProject(CreateProjectRequest request, ServerCallContext context) =>
        Task.FromResult(new OpenProgramReply { Success = false, Error = Boom });

    public override Task<SaveProgramReply> SaveProgram(SaveProgramRequest request, ServerCallContext context) =>
        Task.FromResult(new SaveProgramReply { Success = false, Error = Boom });

    public override Task<AckReply> CloseProgram(CloseProgramRequest request, ServerCallContext context) =>
        Task.FromResult(new AckReply { Success = false, Error = Boom });

    public override Task<DecompileReply> DecompileFunction(DecompileRequest request, ServerCallContext context) =>
        Task.FromResult(new DecompileReply { Success = false, Error = Boom });

    public override async Task DecompileFunctions(DecompileFunctionsRequest request,
        IServerStreamWriter<DecompileReply> responseStream, ServerCallContext context) =>
        await responseStream.WriteAsync(new DecompileReply { Success = false, Error = Boom });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply { Success = false, Error = Boom });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply { Success = false, Error = Boom });

    public override Task<ReferencesReply> GetReferencesTo(ReferencesRequest request, ServerCallContext context) =>
        Task.FromResult(new ReferencesReply { Success = false, Error = Boom });

    public override Task<ReferencesReply> GetReferencesFrom(ReferencesRequest request, ServerCallContext context) =>
        Task.FromResult(new ReferencesReply { Success = false, Error = Boom });

    public override Task<ReferencesReply> GetFunctionReferences(ReferencesRequest request, ServerCallContext context) =>
        Task.FromResult(new ReferencesReply { Success = false, Error = Boom });

    public override Task<ListSymbolsReply> ListSymbols(ListSymbolsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListSymbolsReply { Success = false, Error = Boom });

    public override Task<ListSymbolsReply> GetSymbolsAt(SymbolsAtRequest request, ServerCallContext context) =>
        Task.FromResult(new ListSymbolsReply { Success = false, Error = Boom });

    public override Task<RenameSymbolReply> RenameSymbol(RenameSymbolRequest request, ServerCallContext context) =>
        Task.FromResult(new RenameSymbolReply { Success = false, Error = Boom });

    public override Task<FindStringsReply> FindStrings(FindStringsRequest request, ServerCallContext context) =>
        Task.FromResult(new FindStringsReply { Success = false, Error = Boom });

    public override Task<ReadBytesReply> ReadBytes(ReadBytesRequest request, ServerCallContext context) =>
        Task.FromResult(new ReadBytesReply { Success = false, Error = Boom });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply { Success = false, Error = Boom });

    public override Task<DecodeInstructionsReply> DecodeInstructions(DecodeInstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new DecodeInstructionsReply { Success = false, Error = Boom });

    public override Task<FlowBodyReply> GetFlowBody(FlowBodyRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowBodyReply { Success = false, Error = Boom });

    public override Task<InstructionDetailReply> GetInstructionDetail(InstructionDetailRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionDetailReply { Success = false, Error = Boom });

    public override Task<DataReply> GetDataAt(DataAtRequest request, ServerCallContext context) =>
        Task.FromResult(new DataReply { Success = false, Error = Boom });

    public override Task<ApplyDataTypeReply> ApplyDataType(ApplyDataTypeRequest request, ServerCallContext context) =>
        Task.FromResult(new ApplyDataTypeReply { Success = false, Error = Boom });

    public override Task<PreviewDataTypeReply> PreviewDataType(PreviewDataTypeRequest request, ServerCallContext context) =>
        Task.FromResult(new PreviewDataTypeReply { Success = false, Error = Boom });

    public override Task BeginPass(BeginPassRequest request, IServerStreamWriter<BeginPassReply> responseStream, ServerCallContext context) =>
        responseStream.WriteAsync(new BeginPassReply { Success = false, Error = Boom });

    public override Task<DataTypesReply> ListDataTypes(DataTypesRequest request, ServerCallContext context) =>
        Task.FromResult(new DataTypesReply { Success = false, Error = Boom });

    public override Task<CommentsReply> GetComments(CommentsRequest request, ServerCallContext context) =>
        Task.FromResult(new CommentsReply { Success = false, Error = Boom });

    public override Task<MarkupAckReply> SetComment(SetCommentRequest request, ServerCallContext context) =>
        Task.FromResult(new MarkupAckReply { Success = false, Error = Boom });

    public override Task<BookmarksReply> GetBookmarks(BookmarksRequest request, ServerCallContext context) =>
        Task.FromResult(new BookmarksReply { Success = false, Error = Boom });

    public override Task<MarkupAckReply> SetBookmark(SetBookmarkRequest request, ServerCallContext context) =>
        Task.FromResult(new MarkupAckReply { Success = false, Error = Boom });

    public override Task<DefineFunctionReply> DefineFunction(DefineFunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new DefineFunctionReply { Success = false, Error = Boom });

    public override Task<DefineStructReply> DefineStruct(DefineStructRequest request, ServerCallContext context) =>
        Task.FromResult(new DefineStructReply { Success = false, Error = Boom });

    public override Task<DefinePointedFunctionsReply> DefinePointedFunctions(DefinePointedFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new DefinePointedFunctionsReply { Success = false, Error = Boom });

    public override Task<AnalyzeReply> Analyze(AnalyzeRequest request, ServerCallContext context) =>
        Task.FromResult(new AnalyzeReply { Success = false, Error = Boom });

    public override Task<CallArgumentsReply> CallArguments(CallArgumentsRequest request, ServerCallContext context) =>
        Task.FromResult(new CallArgumentsReply { Success = false, Error = Boom });

    public override Task<FieldAccessReply> FieldAccess(FieldAccessRequest request, ServerCallContext context) =>
        Task.FromResult(new FieldAccessReply { Success = false, Error = Boom });

    public override Task<FindBytesReply> FindBytes(FindBytesRequest request, ServerCallContext context) =>
        Task.FromResult(new FindBytesReply { Success = false, Error = Boom });

    public override Task<ListMemoryBlocksReply> ListMemoryBlocks(ListMemoryBlocksRequest request, ServerCallContext context) =>
        Task.FromResult(new ListMemoryBlocksReply { Success = false, Error = Boom });

    public override Task<DescribeAddressReply> DescribeAddress(DescribeAddressRequest request, ServerCallContext context) =>
        Task.FromResult(new DescribeAddressReply { Success = false, Error = Boom });

    public override Task<ListLanguagesReply> ListLanguages(ListLanguagesRequest request, ServerCallContext context) =>
        Task.FromResult(new ListLanguagesReply { Success = false, Error = Boom });

    public override Task<RunScriptReply> RunScript(RunScriptRequest request, ServerCallContext context) =>
        Task.FromResult(new RunScriptReply { Success = false, Error = Boom });

    public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListImportsReply { Success = false, Error = Boom });

    public override Task<ListExportsReply> ListExports(ListExportsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListExportsReply { Success = false, Error = Boom });

    public override Task<GetDataTypeReply> GetDataType(GetDataTypeRequest request, ServerCallContext context) =>
        Task.FromResult(new GetDataTypeReply { Success = false, Error = Boom });

    public override Task<ListProjectProgramsReply> ListProjectPrograms(ListProjectProgramsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListProjectProgramsReply { Success = false, Error = Boom });

    public override Task<ListReferencesReply> ListReferences(ListReferencesRequest request, ServerCallContext context) =>
        Task.FromResult(new ListReferencesReply { Success = false, Error = Boom });

    public override Task<ListCommentsReply> ListComments(ListCommentsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListCommentsReply { Success = false, Error = Boom });

    public override Task<ListDataItemsReply> ListDataItems(ListDataItemsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListDataItemsReply { Success = false, Error = Boom });

    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = false, Error = Boom });

    public override Task<FlowGapSitesReply> ListFlowGapSites(FlowGapSitesRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapSitesReply { Success = false, Error = Boom });

    public override Task<UndefinedCodeReply> FindUndefinedCode(UndefinedCodeRequest request, ServerCallContext context) =>
        Task.FromResult(new UndefinedCodeReply { Success = false, Error = Boom });

    public override Task<InstructionCensusReply> GetInstructionCensus(InstructionCensusRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionCensusReply { Success = false, Error = Boom });

    public override Task<FindValuesReply> FindValues(FindValuesRequest request, ServerCallContext context) =>
        Task.FromResult(new FindValuesReply { Success = false, Error = Boom });
}
