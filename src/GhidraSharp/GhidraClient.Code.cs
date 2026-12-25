using System.Globalization;
using System.Runtime.CompilerServices;
using Grpc.Core;
using Const24.GhidraSharp.Protocol;

namespace Const24.GhidraSharp;

public sealed partial class GhidraClient
{
    /// <summary>Decompile the function whose entry point is <paramref name="address"/> (hex, e.g. <c>0x21e0</c>).</summary>
    /// <param name="address">Entry-point address of the function.</param>
    /// <param name="timeoutSeconds">Decompiler timeout; 0 uses the server default.</param>
    /// <param name="ct">Cancellation token.</param>
    public Task<Decompilation> DecompileAtAsync(string address, int timeoutSeconds = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        return DecompileAsync(new DecompileRequest { Address = address, TimeoutSeconds = timeoutSeconds }, ct);
    }

    /// <summary>Decompile the function named <paramref name="name"/>.</summary>
    /// <param name="name">Function name (e.g. <c>FUN_000021e0</c> or a user-applied name).</param>
    /// <param name="timeoutSeconds">Decompiler timeout; 0 uses the server default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="AmbiguousFunctionNameException">Several functions have that name.</exception>
    public Task<Decompilation> DecompileByNameAsync(string name, int timeoutSeconds = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        return DecompileAsync(new DecompileRequest { Name = name, TimeoutSeconds = timeoutSeconds }, ct);
    }

    /// <summary>
    /// Decompile from <paramref name="address"/> as if a function started there, when no function holds it, writing
    /// nothing; <see cref="Decompilation.NoFunction"/> says so. An address a function holds decompiles that function.
    /// </summary>
    /// <param name="address">Where the code starts (hex), in initialized memory, not inside an instruction or defined data.</param>
    /// <param name="timeoutSeconds">Decompiler timeout; 0 uses the server default.</param>
    /// <param name="ct">Cancellation token.</param>
    public Task<Decompilation> DecompileFromAddressAsync(string address, int timeoutSeconds = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        return DecompileAsync(new DecompileRequest { Address = address, TimeoutSeconds = timeoutSeconds, AsEntry = true }, ct);
    }

    private async Task<Decompilation> DecompileAsync(DecompileRequest request, CancellationToken ct)
    {
        var reply = await _client.DecompileFunctionAsync(request, cancellationToken: ct);
        if (reply.AmbiguousEntries.Count > 0)
        {
            throw new AmbiguousFunctionNameException(request.Name, [.. reply.AmbiguousEntries], reply.Error);
        }
        return ToDecompilation(reply);
    }

    /// <summary>
    /// Batch decompile, streamed: one round trip, results arrive as they are
    /// produced server-side. Pass <paramref name="all"/> to sweep the whole
    /// program, or specific entry <paramref name="addresses"/> (hex).
    /// </summary>
    /// <remarks>Results arrive in request order — for <paramref name="all"/>, in ascending entry
    /// address. A per-function failure carries the entry address it failed on, so a sweep can be
    /// retried on exactly the functions that failed. The server decompiles the next function once this
    /// reader can take the last, and holds the engine for one function at a time, so other calls on that server
    /// are answered between two functions and an edit made meanwhile shows in what is decompiled after it.
    /// A function removed meanwhile is a failure at its entry, and a sweep whose program was closed or
    /// reopened under it ends with a failure that has no <see cref="Decompilation.EntryPoint"/>.</remarks>
    /// <param name="addresses">Entry addresses to decompile (ignored when <paramref name="all"/> is true).</param>
    /// <param name="all">Decompile every function <see cref="ListFunctionsAsync"/> lists.</param>
    /// <param name="timeoutSeconds">Per-function decompiler timeout (0 = server default).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="ArgumentException">Neither <paramref name="all"/> nor any address was given.</exception>
    public async IAsyncEnumerable<Decompilation> DecompileManyAsync(
        IEnumerable<string>? addresses = null,
        bool all = false,
        int timeoutSeconds = 0,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        var request = new DecompileFunctionsRequest { All = all, TimeoutSeconds = timeoutSeconds };
        if (addresses is not null)
        {
            request.Addresses.AddRange(addresses);
        }
        // Answered, asking for nothing gives zero results, which reads exactly like "this program has no functions".
        if (!all && request.Addresses.Count == 0)
        {
            throw new ArgumentException(
                $"nothing to decompile: pass {nameof(all)}: true, or at least one entry address.", nameof(addresses));
        }

        using var call = _client.DecompileFunctions(request, cancellationToken: ct);
        await foreach (var reply in call.ResponseStream.ReadAllAsync(ct))
        {
            yield return ToDecompilation(reply);
        }
    }

    private static Decompilation ToDecompilation(DecompileReply r) => new()
    {
        IsSuccess = r.Success,
        EntryPoint = r.EntryAddress,
        Signature = r.Signature,
        CCode = r.CCode,
        Error = r.Error,
        NoFunction = r.NoFunction,
        Inputs = [.. r.Inputs],
    };

    /// <summary>
    /// What each recorded call to the function holding <paramref name="address"/> passes, a page of call sites at a time,
    /// in address order. The server decompiles each caller once a page, so a page costs about a decompile per caller.
    /// </summary>
    /// <param name="address">The function's entry, or any address in its body (hex).</param>
    /// <param name="offset">Call sites to skip.</param>
    /// <param name="limit">Call sites to read; 0 asks for 100, and the server reads at most 1000.</param>
    /// <param name="timeoutSeconds">Each caller's decompiler timeout; 0 uses the server default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or no function holds the address.</exception>
    public async Task<CallArguments> GetCallArgumentsAsync(
        string address, int offset = 0, int limit = 0, int timeoutSeconds = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(limit);
        var reply = await _client.CallArgumentsAsync(
            new CallArgumentsRequest { Address = address, Offset = offset, Limit = limit, TimeoutSeconds = timeoutSeconds },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"CallArguments failed: {reply.Error}");
        }
        return ToCallArguments(reply);
    }

    /// <summary>
    /// What one call instruction passes, as the decompiler reads its caller: a call through a register or memory too, which
    /// no analysis resolved and <see cref="GetCallArgumentsAsync"/> therefore cannot reach. The reply holds that one site,
    /// and <see cref="CallArguments.FunctionEntry"/> names the function the decompiled call goes to, or is empty.
    /// </summary>
    /// <param name="callSite">The call instruction's address (hex).</param>
    /// <param name="timeoutSeconds">The caller's decompiler timeout; 0 uses the server default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or no call instruction starts at the address.</exception>
    public async Task<CallArguments> GetCallSiteArgumentsAsync(string callSite, int timeoutSeconds = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(callSite);
        var reply = await _client.CallArgumentsAsync(
            new CallArgumentsRequest { CallSite = callSite, TimeoutSeconds = timeoutSeconds },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"CallArguments failed: {reply.Error}");
        }
        return ToCallArguments(reply);
    }

    private static CallArguments ToCallArguments(CallArgumentsReply reply) => new()
    {
        FunctionEntry = reply.FunctionEntry,
        Total = reply.Total,
        OtherReferences = reply.OtherReferences,
        Sites = [.. reply.Sites.Select(ToCallSite)],
    };

    /// <summary>
    /// The memory each function reads and writes through an address it computes, as the decompiler keeps it: each access by
    /// the value the address is made from and the offset from that value. A page of functions at a time, in entry order; the
    /// server decompiles each, and holds each access against its instruction, so a row's offset and size are the
    /// instruction's. Memory at an address fixed in the code is not here: <see cref="GetReferencesToAsync"/> has its reads
    /// and writes where the program has memory at the address.
    /// </summary>
    /// <param name="functions">Any address in each function to read (hex); null or empty reads every function the program defines.</param>
    /// <param name="onBase">
    /// Keep the accesses on this base alone: a base as <see cref="FieldAccess.Base"/> prints it, a register by any of its
    /// names, or the decompiler's name for the value. Null keeps every base.
    /// </param>
    /// <param name="fieldOffset">
    /// Keep the accesses that touch <paramref name="fieldSize"/> bytes at this offset from the base; null keeps every offset.
    /// </param>
    /// <param name="fieldSize">Bytes in the field; 0 asks for 1.</param>
    /// <param name="offset">Functions to skip.</param>
    /// <param name="limit">Functions to read; 0 asks for 1000, which is also the most the server reads.</param>
    /// <param name="maxRows">The page ends after the function that takes it to this many accesses; 0 asks for 5000.</param>
    /// <param name="timeoutSeconds">Each function's decompiler timeout; 0 uses the server default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, no function holds an address, or the base is a fixed address.</exception>
    public async Task<FieldAccesses> GetFieldAccessesAsync(
        IReadOnlyList<string>? functions = null,
        string? onBase = null,
        long? fieldOffset = null,
        int fieldSize = 0,
        int offset = 0,
        int limit = 0,
        int maxRows = 0,
        int timeoutSeconds = 0,
        CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(fieldSize);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(limit);
        ArgumentOutOfRangeException.ThrowIfNegative(maxRows);
        var request = new FieldAccessRequest
        {
            Offset = offset,
            Limit = limit,
            TimeoutSeconds = timeoutSeconds,
            Base = onBase ?? "",
            FieldSize = fieldSize,
            MaxRows = maxRows,
        };
        request.Addresses.AddRange(functions ?? []);
        // Unset, not zero, asks for every offset: offset 0 is a field like any other.
        if (fieldOffset is { } wanted)
        {
            request.FieldOffset = wanted;
        }
        var reply = await _client.FieldAccessAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"FieldAccess failed: {reply.Error}");
        }
        return new FieldAccesses
        {
            Total = reply.Total,
            FunctionsRead = reply.FunctionsRead,
            StoppedBy = NullIfEmpty(reply.StoppedBy),
            Accesses = [.. reply.Accesses.Select(a => new FieldAccess
            {
                Address = a.Address,
                FunctionEntry = a.FunctionEntry,
                FunctionName = a.FunctionName,
                Kind = a.Kind switch
                {
                    "read" => FieldAccessKind.Read,
                    "write" => FieldAccessKind.Write,
                    "address" => FieldAccessKind.Address,
                    _ => throw new GhidraException($"FieldAccess returned an access of a kind this client does not know: '{a.Kind}'"),
                },
                Base = NullIfEmpty(a.Base),
                Variable = NullIfEmpty(a.Variable),
                Offset = a.Offset,
                Size = a.Size,
                IsIndexed = a.Indexed,
                BaseMayHaveChanged = a.BaseMayHaveChanged,
                MergedWith = [.. a.MergedWith],
                IsWiderThanInstruction = a.WiderThanInstruction,
            })],
            Failures = [.. reply.Failures.Select(f => new FieldAccessFailure
            {
                FunctionEntry = f.FunctionEntry,
                FunctionName = f.FunctionName,
                Error = f.Error,
            })],
        };
    }

    private static CallSite ToCallSite(Protocol.CallSite s) => new()
    {
        Address = s.Address,
        CallerEntry = NullIfEmpty(s.CallerEntry),
        CallerName = NullIfEmpty(s.CallerName),
        Error = NullIfEmpty(s.Error),
        Arguments = [.. s.Arguments.Select(a => new CallArgument
        {
            Index = a.Index,
            DataType = a.DataType,
            Constant = a.HasConstant ? ulong.Parse(a.Constant, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture) : null,
            Variable = NullIfEmpty(a.Variable),
            TargetName = NullIfEmpty(a.TargetName),
            TargetValue = NullIfEmpty(a.TargetValue),
            Storage = NullIfEmpty(a.Storage),
            StorageSource = a.StorageSource switch
            {
                "" => null,
                "recorded" => ArgumentStorageSource.Recorded,
                "convention" => ArgumentStorageSource.Convention,
                _ => throw new GhidraException($"CallArguments returned a storage source this client does not know: '{a.StorageSource}'"),
            },
            FrameOffset = a.HasFrameOffset ? a.FrameOffset : null,
        })],
        Convention = NullIfEmpty(s.Convention),
    };

    /// <summary>
    /// List the functions the current program defines: not imported functions, nor the placeholder a
    /// loader makes for one, which <see cref="ListImportsAsync"/> has. The result is a plain list,
    /// ready to query with LINQ (e.g. <c>funcs.Where(f =&gt; f.Calls.Contains("..."))</c>).
    /// </summary>
    /// <param name="includeCalls">Populate each function's <see cref="GhidraFunction.Calls"/> (its callees); costs an extra pass server-side.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open.</exception>
    /// <exception cref="GhidraServerTooOldException">The server, older than this client, named callees without their entries.</exception>
    public async Task<IReadOnlyList<GhidraFunction>> ListFunctionsAsync(bool includeCalls = false, CancellationToken ct = default)
    {
        var reply = await _client.ListFunctionsAsync(
            new ListFunctionsRequest { IncludeCalls = includeCalls }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListFunctions failed: {reply.Error}");
        }
        return [.. reply.Functions.Select(f => ToFunction(f, includeCalls))];
    }

    private static GhidraFunction ToFunction(FunctionInfo f, bool includeCalls)
    {
        // An older server names callees and gives no entries, and a reader of the second list would
        // find every function a leaf.
        if (f.Calls.Count != f.CallEntries.Count)
        {
            throw new GhidraServerTooOldException(
                $"the server gave '{f.Name}' {f.Calls.Count} callees and {f.CallEntries.Count} entries for them: it is older than this client; {GhidraServerTooOldException.Remedy}");
        }
        return new()
        {
            Name = f.Name,
            EntryPoint = f.EntryAddress,
            Size = f.Size,
            Body = [.. f.Body.Select(r => new AddressRange { Start = r.Start, End = r.End })],
            ParameterCount = f.ParameterCount,
            IsThunk = f.IsThunk,
            // Null when they were not asked for, so a caller cannot mistake "not requested" for "a leaf".
            Calls = includeCalls ? [.. f.Calls] : null,
            CallEntries = includeCalls ? [.. f.CallEntries] : null,
            ThunkTargetName = f.ThunkTargetName.Length == 0 ? null : f.ThunkTargetName,
            ThunkTargetEntry = f.ThunkTargetEntry.Length == 0 ? null : f.ThunkTargetEntry,
        };
    }

    /// <summary>Full detail for the function whose entry point is <paramref name="address"/> (hex).</summary>
    /// <param name="address">Entry-point address of the function.</param>
    /// <param name="includeCallers">Populate <see cref="FunctionDetail.Callers"/>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or no function at the address.</exception>
    public Task<FunctionDetail> GetFunctionAtAsync(string address, bool includeCallers = true, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        return GetFunctionAsync(new FunctionRequest { Address = address, IncludeCallers = includeCallers }, ct);
    }

    /// <summary>Full detail for the function named <paramref name="name"/>.</summary>
    /// <param name="name">Function name.</param>
    /// <param name="includeCallers">Populate <see cref="FunctionDetail.Callers"/>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or no such function.</exception>
    /// <exception cref="AmbiguousFunctionNameException">Several functions have that name.</exception>
    public Task<FunctionDetail> GetFunctionByNameAsync(string name, bool includeCallers = true, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        return GetFunctionAsync(new FunctionRequest { Name = name, IncludeCallers = includeCallers }, ct);
    }

    private async Task<FunctionDetail> GetFunctionAsync(FunctionRequest request, CancellationToken ct)
    {
        var reply = await _client.GetFunctionAsync(request, cancellationToken: ct);
        if (reply.AmbiguousEntries.Count > 0)
        {
            throw new AmbiguousFunctionNameException(request.Name, [.. reply.AmbiguousEntries], reply.Error);
        }
        if (!reply.Success || reply.Function is null)
        {
            throw new GhidraException($"GetFunction failed: {reply.Error}");
        }
        var f = reply.Function;
        return new FunctionDetail
        {
            Name = f.Name,
            EntryPoint = f.EntryAddress,
            Signature = f.Signature,
            ReturnType = f.ReturnType,
            CallingConvention = f.CallingConvention,
            NoReturn = f.NoReturn,
            VarArgs = f.Varargs,
            Inline = f.Inline,
            Size = f.Size,
            Parameters = [.. f.Parameters.Select(ToVariable)],
            Locals = [.. f.LocalVariables.Select(ToVariable)],
            // Null when they were not asked for, so "no callers" stays distinguishable from "not requested".
            Callers = request.IncludeCallers ? [.. f.Callers] : null,
            ThunkTargetEntry = f.ThunkTargetEntry.Length == 0 ? null : f.ThunkTargetEntry,
        };
    }

    private static GhidraVariable ToVariable(Variable v) => new()
    {
        Name = v.Name,
        DataType = v.DataType,
        Storage = v.Storage,
    };

    /// <summary>
    /// What <paramref name="address"/> is: the memory block and the function holding it, and whether an
    /// instruction, defined data or undefined bytes are there. Having none of them is an answer here, where
    /// <see cref="GetFunctionAtAsync"/> has to throw.
    /// </summary>
    /// <param name="address">The address to ask about (hex).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the text is not an address.</exception>
    public Task<AddressDescription> DescribeAddressAsync(string address, CancellationToken ct = default) =>
        DescribeAddressAsync(address, 0, ct);

    /// <summary>
    /// What <paramref name="address"/> is, and in <see cref="AddressDescription.LastAddress"/> where the last of
    /// <paramref name="length"/> bytes from it lies. Where addresses count words a caller cannot add a length to one.
    /// </summary>
    /// <param name="address">The address to ask about (hex).</param>
    /// <param name="length">How many bytes from it; 0 asks about no run.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the text is not an address.</exception>
    public async Task<AddressDescription> DescribeAddressAsync(string address, int length, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        var reply = await _client.DescribeAddressAsync(new DescribeAddressRequest { Address = address, Length = length }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"DescribeAddress failed: {reply.Error}");
        }
        return new AddressDescription
        {
            Address = reply.Address,
            MemoryBlock = reply.MemoryBlock.Length == 0 ? null : reply.MemoryBlock,
            FunctionName = reply.FunctionName.Length == 0 ? null : reply.FunctionName,
            FunctionEntry = reply.FunctionEntry.Length == 0 ? null : reply.FunctionEntry,
            CodeUnit = reply.CodeUnit.Length == 0 ? null : reply.CodeUnit,
            CodeUnitStart = reply.CodeUnitStart.Length == 0 ? null : reply.CodeUnitStart,
            LastAddress = reply.LastAddress.Length == 0 ? null : reply.LastAddress,
        };
    }

    /// <summary>
    /// Read the disassembled instructions (the listing) Ghidra already has at
    /// <paramref name="address"/>. Does not run the disassembler — it returns what
    /// analysis produced.
    /// </summary>
    /// <param name="address">Where to start (hex); with no maximum, any address in the function.</param>
    /// <param name="maxInstructions">Maximum instructions to return; 0 returns the whole function containing the address, in address order, even what lies below the address (or a default cap when not inside one). A read from the address stays in its address space.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<IReadOnlyList<GhidraInstruction>> GetInstructionsAsync(
        string address, int maxInstructions = 0, CancellationToken ct = default) =>
        (await ReadListingAsync(address, maxInstructions, ct).ConfigureAwait(false)).Instructions;

    /// <summary>
    /// <see cref="GetInstructionsAsync"/>, and how many bytes the read passed before its first instruction, which
    /// the instructions alone cannot say where addresses count words.
    /// </summary>
    /// <param name="address">Where to start (hex); with no maximum, any address in the function.</param>
    /// <param name="maxInstructions">Maximum instructions to return; 0 returns the whole function containing the address, as <see cref="GetInstructionsAsync"/> does.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<ListingRead> ReadListingAsync(string address, int maxInstructions = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetInstructionsAsync(
            new InstructionsRequest { Address = address, MaxInstructions = maxInstructions }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetInstructions failed: {reply.Error}");
        }
        return new ListingRead
        {
            Instructions = [.. reply.Instructions.Select(ToInstruction)],
            SkippedBytes = reply.HasSkippedBytes ? reply.SkippedBytes : null,
        };
    }

    private static GhidraInstruction ToInstruction(Instruction i) => new()
    {
        Address = i.Address,
        Mnemonic = i.Mnemonic,
        Representation = i.Representation,
        Bytes = i.RawBytes.ToByteArray(),
        Length = i.Length,
        MaskedRepresentation = i.MaskedRepresentation,
        StackVariables = [.. i.StackVariables.Select(s => new ListedStackVariable(
            s.FrameOffset, s.Name.Length > 0 ? s.Name : null, s.Storage.Length > 0 ? s.Storage : null))],
        Constants = [.. i.Constants],
        Operands = [.. i.Operands.Select(o => new ListedOperand(o.Text, o.IsAddress, o.PcRelative, o.FlowTarget)
        {
            SeparatorBefore = o.SeparatorBefore,
            MaskedText = o.MaskedText,
        })],
    };

    /// <summary>
    /// The body a function made at <paramref name="address"/> would have, where no function holds it, with nothing
    /// written, so on a program opened read-only too: the instructions flow reaches from the address but through
    /// calls, the listing's where they stand and decoded from the bytes where they do not. It is the body
    /// <see cref="DefineFunctionAsync"/> gives there, and <see cref="CodeFingerprint.Of(FlowBody)"/> its fingerprint,
    /// but for code that only jumps away and that Ghidra takes for a stub: it is followed through its jump, where
    /// DefineFunctionAsync makes a thunk of it.
    /// </summary>
    /// <param name="address">Where the body is entered (hex).</param>
    /// <param name="maxInstructions">How many instructions at most; 0 is 16384, and more than 65536 is refused. A walk that ends there says so in <see cref="FlowBody.Truncated"/>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">
    /// No program is open, the address is invalid, or code cannot start there: no initialized memory, defined data,
    /// the inside of an instruction, or bytes that decode to no instruction.
    /// </exception>
    public async Task<FlowBody> GetFlowBodyAsync(string address, int maxInstructions = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentOutOfRangeException.ThrowIfNegative(maxInstructions);
        var reply = await _client.GetFlowBodyAsync(
            new FlowBodyRequest { Address = address, MaxInstructions = (uint)maxInstructions }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetFlowBody failed: {reply.Error}");
        }
        if (reply.Calls.Count != reply.CallEntries.Count)
        {
            throw new GhidraServerTooOldException(
                $"the server gave the body at {address} {reply.Calls.Count} callees and {reply.CallEntries.Count} entries for them: it is not this client's; {GhidraServerTooOldException.Remedy}");
        }
        return new FlowBody
        {
            HeldBy = reply.HeldBy.Length == 0 ? null : reply.HeldBy,
            Entry = reply.Entry,
            Body = [.. reply.Body.Select(r => new AddressRange { Start = r.Start, End = r.End })],
            Size = reply.Size,
            Instructions = [.. reply.Instructions.Select(ToInstruction)],
            DecodedInstructions = checked((int)reply.DecodedInstructions),
            Calls = [.. reply.Calls],
            CallEntries = [.. reply.CallEntries],
            Truncated = reply.Truncated,
            DecodingStopped = [.. reply.DecodingStopped.Select(s => new DecodingStop { Address = s.Address, Reason = s.Reason })],
        };
    }

    /// <summary>
    /// Decode the bytes at <paramref name="address"/> into instructions, in address order, writing nothing to the
    /// program, and say for each what the listing holds there. Decoding stops at <paramref name="count"/>
    /// instructions, at bytes that encode none, or where the bytes end.
    /// </summary>
    /// <param name="address">Where the first instruction starts (hex).</param>
    /// <param name="count">How many instructions at most, up to 256; 0 decodes 16.</param>
    /// <param name="languageId">
    /// Another language to decode under, which reads the bytes at the same offsets with its default context; <c>null</c>
    /// decodes under the program's language with the context the program records.
    /// </param>
    /// <param name="context">
    /// Values for fields of the context register that stand over the recorded or default ones where they hold, for
    /// this call alone: what the bytes read as in another instruction set, with nothing written.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">
    /// No program is open, the address is invalid, the count is out of range, no language has the id, or the language
    /// does not take an entry of the context.
    /// </exception>
    public async Task<InstructionDecoding> DecodeInstructionsAsync(
        string address, int count = 0, string? languageId = null, IReadOnlyList<ContextValue>? context = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        var request = new DecodeInstructionsRequest { Address = address, Count = (uint)count, LanguageId = languageId ?? "" };
        request.Context.AddRange((context ?? []).Select(ToWire));
        var reply = await _client.DecodeInstructionsAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"DecodeInstructions failed: {reply.Error}");
        }
        return new InstructionDecoding
        {
            LanguageId = reply.LanguageId,
            Instructions = [.. reply.Instructions.Select(i => new DecodedInstruction
            {
                Address = i.Address,
                Mnemonic = i.Mnemonic,
                Representation = i.Representation,
                Bytes = i.RawBytes.ToByteArray(),
                Flow = i.Flow,
                InListing = i.InListing,
            })],
            StoppedAt = reply.StoppedAt,
            StopReason = reply.StopReason,
        };
    }

    /// <summary>One instruction in full: structured operands and raw PCode, at <paramref name="address"/> (hex).</summary>
    /// <param name="address">The instruction's address.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, no instruction there, or invalid address.</exception>
    public async Task<GhidraInstructionDetail> GetInstructionDetailAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetInstructionDetailAsync(
            new InstructionDetailRequest { Address = address }, cancellationToken: ct);
        if (!reply.Success || reply.Instruction is null)
        {
            throw new GhidraException($"GetInstructionDetail failed: {reply.Error}");
        }
        var d = reply.Instruction;
        return new GhidraInstructionDetail
        {
            Address = d.Address,
            Mnemonic = d.Mnemonic,
            Representation = d.Representation,
            Bytes = d.RawBytes.ToByteArray(),
            Length = d.Length,
            Operands = [.. d.Operands.Select(o => new Operand
            {
                Index = o.Index,
                Representation = o.Representation,
                Type = o.Type,
                Register = o.Register,
                HasScalar = o.HasScalar,
                Scalar = o.Scalar,
            })],
            Pcode = [.. d.Pcode.Select(p => new PcodeOp
            {
                Mnemonic = p.Mnemonic,
                Output = p.Output,
                Inputs = [.. p.Inputs],
            })],
        };
    }

    private const int InitialReadBuffer = 1 << 20;   // capacity hint for a stitched read, nothing more

    /// <summary>Read <paramref name="length"/> raw bytes of program memory starting at <paramref name="address"/> (hex).</summary>
    /// <remarks>The server answers a single request from at most one 1 MiB chunk, so a larger read is
    /// issued as several requests and stitched together here — the method returns what it was asked for.
    /// A short result therefore means memory genuinely ended (a block boundary), not that a cap was hit.</remarks>
    /// <param name="address">Start address.</param>
    /// <param name="length">Number of bytes to read; fewer are returned only where readable memory ends.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, the address is invalid, or the region is unreadable.</exception>
    /// <exception cref="GhidraServerTooOldException">The read has to go on and the server, being older than this client, does not say where.</exception>
    public async Task<byte[]> ReadBytesAsync(string address, int length, CancellationToken ct = default) =>
        (await ReadMemoryAsync(address, length, ct).ConfigureAwait(false)).Bytes;

    /// <summary>
    /// <see cref="ReadBytesAsync"/>, and the address to go on from. Use that rather than adding a byte count to
    /// an address, which is wrong where addresses count words.
    /// </summary>
    /// <param name="address">Start address.</param>
    /// <param name="length">Number of bytes to read; fewer are returned only where readable memory ends.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, the address is invalid, or the region is unreadable.</exception>
    /// <exception cref="GhidraServerTooOldException">The read has to go on and the server, being older than this client, does not say where.</exception>
    public async Task<MemoryRead> ReadMemoryAsync(string address, int length, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);

        // Ask until satisfied, and let the server say when it has no more. Deliberately no assumption
        // here about how much one request yields: encoding the server's chunk size in the client
        // makes the loop silently truncate the day that size changes.
        var collected = new List<byte>(Math.Min(length, InitialReadBuffer));
        var next = address;
        while (collected.Count < length && next is not null)
        {
            var reply = await _client.ReadBytesAsync(
                new ReadBytesRequest { Address = next, Length = length - collected.Count }, cancellationToken: ct);
            if (!reply.Success)
            {
                // Only the first request's failure belongs to the caller. A later one means readable
                // memory ran out mid-read — a short result, not a reason to discard what the earlier
                // requests already returned.
                if (collected.Count > 0)
                {
                    break;
                }
                throw new GhidraException($"ReadBytes failed: {reply.Error}");
            }
            var chunk = reply.Data.Span;
            if (chunk.IsEmpty)
            {
                break;
            }
            collected.AddRange(chunk);
            // Stopping here would read as memory ending, on a read this server may have capped.
            if (!reply.HasNextAddress && collected.Count < length)
            {
                throw new GhidraServerTooOldException("the server did not say where this read goes on: it is older than this client; " + GhidraServerTooOldException.Remedy);
            }
            next = reply.NextAddress.Length > 0 ? reply.NextAddress : null;
        }
        return new MemoryRead { Bytes = [.. collected], NextAddress = collected.Count == length ? next : null };
    }
}
