namespace Const24.GhidraSharp;

/// <summary>
/// A function in the current program, carrying enough detail to query a whole
/// list client-side with LINQ without a round trip per function.
/// </summary>
public sealed record GhidraFunction
{
    /// <summary>The function's name (e.g. an auto-generated <c>FUN_00002730</c> or a user-applied name).</summary>
    public required string Name { get; init; }

    /// <summary>The entry-point address as hex (Ghidra's <c>Function.getEntryPoint()</c>), e.g. <c>"00002730"</c>.</summary>
    public required string EntryPoint { get; init; }

    /// <summary>
    /// How many addresses the body holds (Ghidra's <c>getBody().getNumAddresses()</c>). A count, not an
    /// extent: <see cref="Body"/> says where they are.
    /// </summary>
    public required ulong Size { get; init; }

    /// <summary>
    /// The runs of addresses the body is made of, ascending. A split body has several, and one of them can
    /// lie below the entry, so <c>EntryPoint + Size</c> is not where the function ends.
    /// <see cref="FunctionIndex"/> answers which function holds an address.
    /// </summary>
    public required IReadOnlyList<AddressRange> Body { get; init; }

    /// <summary>Number of parameters Ghidra has inferred for the function.</summary>
    public required int ParameterCount { get; init; }

    /// <summary>Whether this is a thunk (a trampoline that forwards to another function).</summary>
    public required bool IsThunk { get; init; }

    /// <summary>
    /// Names of the functions this one calls (its callees), or <c>null</c> when
    /// <see cref="GhidraClient.ListFunctionsAsync"/> was not asked to include calls. Null and empty
    /// mean different things on purpose: empty is "this function calls nothing", null is "nobody
    /// asked" — without that distinction <c>Calls.Count == 0</c> silently reports every function as
    /// a leaf on the default call.
    /// </summary>
    public required IReadOnlyList<string>? Calls { get; init; }

    /// <summary>
    /// The entry point of each function in <see cref="Calls"/>, at the same index, and <c>null</c> when
    /// <see cref="Calls"/> is. A name does not identify a callee: on a C++ binary about half the functions
    /// share one. An imported callee has the <c>EXTERNAL:</c> address <see cref="GhidraClient.ListImportsAsync"/>
    /// gives it, even when a call reaches it through the placeholder a loader made.
    /// </summary>
    public required IReadOnlyList<string>? CallEntries { get; init; }

    /// <summary>
    /// The name of what this thunk forwards to, which <see cref="Calls"/> need not hold, since a jump is not a
    /// call. <c>null</c> when this is not a thunk or calls were not asked for.
    /// </summary>
    public required string? ThunkTargetName { get; init; }

    /// <summary>The entry point of <see cref="ThunkTargetName"/>, addressed as in <see cref="CallEntries"/>.</summary>
    public required string? ThunkTargetEntry { get; init; }
}

/// <summary>
/// Full detail for one function — the typed view beyond <see cref="GhidraFunction"/>:
/// reconstructed prototype, parameters and locals with types, and callers.
/// </summary>
public sealed record FunctionDetail
{
    /// <summary>The function's name.</summary>
    public required string Name { get; init; }

    /// <summary>The entry-point address, as hex.</summary>
    public required string EntryPoint { get; init; }

    /// <summary>The reconstructed prototype string (with calling convention).</summary>
    public required string Signature { get; init; }

    /// <summary>The return type's display name.</summary>
    public required string ReturnType { get; init; }

    /// <summary>The calling convention name (e.g. <c>"__stdcall"</c>, <c>"default"</c>).</summary>
    public required string CallingConvention { get; init; }

    /// <summary>Whether the function is marked no-return.</summary>
    public required bool NoReturn { get; init; }

    /// <summary>Whether the function takes variadic arguments.</summary>
    public required bool VarArgs { get; init; }

    /// <summary>Whether the function is marked inline.</summary>
    public required bool Inline { get; init; }

    /// <summary>How many addresses the body holds. A count, not an extent: a split body lies in several runs.</summary>
    public required ulong Size { get; init; }

    /// <summary>The parameters, in order.</summary>
    public required IReadOnlyList<GhidraVariable> Parameters { get; init; }

    /// <summary>The local variables.</summary>
    public required IReadOnlyList<GhidraVariable> Locals { get; init; }

    /// <summary>
    /// Names of the functions that call this one, or <c>null</c> when callers were not requested —
    /// see <see cref="GhidraFunction.Calls"/> for why null and empty are kept apart.
    /// </summary>
    public required IReadOnlyList<string>? Callers { get; init; }

    /// <summary>
    /// What this thunk forwards to, addressed as in <see cref="GhidraFunction.CallEntries"/>;
    /// <c>null</c> when this is not a thunk.
    /// </summary>
    public required string? ThunkTargetEntry { get; init; }
}

/// <summary>A function parameter or local variable.</summary>
public sealed record GhidraVariable
{
    /// <summary>The variable's name.</summary>
    public required string Name { get; init; }

    /// <summary>Its data type's display name, e.g. <c>"int"</c>, <c>"undefined4 *"</c>.</summary>
    public required string DataType { get; init; }

    /// <summary>Ghidra's storage description, e.g. <c>"r4:4"</c> (register) or <c>"Stack[-0x8]:4"</c>.</summary>
    public required string Storage { get; init; }
}

/// <summary>
/// A run of addresses, each as the server prints it. Where addresses count words that is not plain hex:
/// <c>code:0002.1</c> is byte 1 of word 2, and a run usually ends in a form like it.
/// </summary>
public sealed record AddressRange
{
    /// <summary>The first address.</summary>
    public required string Start { get; init; }

    /// <summary>The last address, inclusive.</summary>
    public required string End { get; init; }
}

/// <summary>
/// The result of decompiling one function to C. Decompilation can fail for an
/// individual function (e.g. a timeout) without being an error for the call, so
/// the outcome is carried in <see cref="IsSuccess"/> rather than thrown.
/// </summary>
public sealed record Decompilation
{
    /// <summary>Whether Ghidra's decompiler completed for this function.</summary>
    public required bool IsSuccess { get; init; }

    /// <summary>The entry-point address of the decompiled function, as hex.</summary>
    public required string EntryPoint { get; init; }

    /// <summary>The reconstructed C signature, e.g. <c>"undefined2 FUN_00002730(void)"</c>.</summary>
    public required string Signature { get; init; }

    /// <summary>The decompiled C source (Ghidra's <c>DecompiledFunction.getC()</c>). Empty when <see cref="IsSuccess"/> is false.</summary>
    public required string CCode { get; init; }

    /// <summary>The decompiler's error message when <see cref="IsSuccess"/> is false; otherwise empty.</summary>
    public required string Error { get; init; }

    /// <summary>
    /// No function holds <see cref="EntryPoint"/>: <see cref="GhidraClient.DecompileFromAddressAsync"/> decompiled the
    /// code from it as if a function started there, and wrote nothing.
    /// </summary>
    public bool NoFunction { get; init; }

    /// <summary>
    /// What the function reads before it writes, in the decompiler's data flow: each register and stack location whose
    /// value at entry reaches its code, as <c>ECX:4</c> or <c>Stack[0x4]:4</c>. A register only saved and restored is not
    /// here, nor the stack pointer, nor a global. Empty on a failure, and from a server older than this client.
    /// </summary>
    public IReadOnlyList<string> Inputs { get; init; } = [];
}

/// <summary>
/// A page of the recorded calls to one function, and what the decompiler says each passes; or one call instruction read
/// alone, by <see cref="GhidraClient.GetCallSiteArgumentsAsync"/>.
/// </summary>
public sealed record CallArguments
{
    /// <summary>
    /// The called function's entry, as the server resolved the address asked about. For one call instruction, the function
    /// the decompiled call goes to, or empty where it goes through a computed address or to an address where no function
    /// starts, and where the site's <see cref="CallSite.Error"/> says no call was read.
    /// </summary>
    public required string FunctionEntry { get; init; }

    /// <summary>
    /// The recorded calls to it over all pages: to its entry, and to the stubs that forward to it. A call no analysis
    /// resolved, through a register or a pointer, is not recorded, so not counted. For one call instruction, 1.
    /// </summary>
    public required int Total { get; init; }

    /// <summary>
    /// The calls from the page's offset, in address order: fewer than asked when the server stopped the page early, as its time
    /// for a page ran out or its decompiler could not be brought back.
    /// </summary>
    public required IReadOnlyList<CallSite> Sites { get; init; }

    /// <summary>References to it that are not calls, such as a pointer to it in data: they pass nothing to read. 0 for one call instruction.</summary>
    public required int OtherReferences { get; init; }
}

/// <summary>One call to the function, and its arguments, or why there are none.</summary>
public sealed record CallSite
{
    /// <summary>The calling instruction.</summary>
    public required string Address { get; init; }

    /// <summary>The entry of the function holding the call, or <c>null</c> when none does.</summary>
    public required string? CallerEntry { get; init; }

    /// <summary>That function's name, qualified, or <c>null</c> when none holds the call.</summary>
    public required string? CallerName { get; init; }

    /// <summary>Why <see cref="Arguments"/> is empty: no function holds the call, the caller did not decompile, or its code has no call here. <c>null</c> when they were read.</summary>
    public required string? Error { get; init; }

    /// <summary>The values the decompiled call passes, the first at index 0.</summary>
    public required IReadOnlyList<CallArgument> Arguments { get; init; }

    /// <summary>
    /// The calling convention an argument's <see cref="CallArgument.Storage"/> follows where its source is
    /// <see cref="ArgumentStorageSource.Convention"/>: the called function's, or the program's default where it names none or
    /// the call goes through a computed address. <c>null</c> where no argument takes its place from a convention, and from an
    /// older server.
    /// </summary>
    public string? Convention { get; init; }
}

/// <summary>What gives the place a call passes an argument in.</summary>
public enum ArgumentStorageSource
{
    /// <summary>The parameter the program records for the called function at the argument's position.</summary>
    Recorded,

    /// <summary>
    /// The place the site's <see cref="CallSite.Convention"/> gives an argument at that position and of that type: the
    /// convention's rule, where the program records no parameter there, and not a place the decompiler read. The decompiler
    /// guessed such a call's arguments, and a call can pass a value elsewhere than its convention says.
    /// </summary>
    Convention,
}

/// <summary>One value a call passes, as the decompiler has it.</summary>
public sealed record CallArgument
{
    /// <summary>Its position, from 0.</summary>
    public required int Index { get; init; }

    /// <summary>The decompiler's type for it, e.g. <c>char *</c>.</summary>
    public required string DataType { get; init; }

    /// <summary>
    /// The value, where the decompiler's expression for it folds to a number from constants alone, unsigned at its size:
    /// -1 passed as a 4-byte int is <c>0xffffffff</c>. <c>null</c> where it reads a register, memory, a call's result or
    /// the stack pointer, so a pointer to a local is never a number here.
    /// </summary>
    public required ulong? Constant { get; init; }

    /// <summary>The decompiler's name for it, such as <c>param_2</c> or <c>iVar1</c>, or <c>null</c> where it has none.</summary>
    public required string? Variable { get; init; }

    /// <summary>For a constant that is an address in the program's memory: the primary symbol there, or <c>null</c>.</summary>
    public required string? TargetName { get; init; }

    /// <summary>... and the defined data there as the listing shows it, cut at 200 characters, or <c>null</c>.</summary>
    public required string? TargetValue { get; init; }

    /// <summary>
    /// Where the call passes it, as Ghidra writes storage and <see cref="FunctionDetail.Parameters"/> a parameter's:
    /// <c>ECX:4</c>, <c>Stack[0x4]:4</c> counted from the called function's stack pointer at its entry, <c>ECX:4 (auto)</c>
    /// for a parameter the convention adds, as <c>this</c>. <see cref="StorageSource"/> says what gives it. <c>null</c> where
    /// neither the program's record nor a calling convention gives a place, and from an older server.
    /// </summary>
    public string? Storage { get; init; }

    /// <summary>What gives <see cref="Storage"/>, or <c>null</c> with no storage.</summary>
    public ArgumentStorageSource? StorageSource { get; init; }

    /// <summary>
    /// Where the value is the stack pointer the calling function had at its entry plus a constant: that constant, the offset
    /// in the caller's frame of what it points to, -4 for a pointer made four bytes below that stack pointer. <c>null</c>
    /// for any other value.
    /// </summary>
    public long? FrameOffset { get; init; }
}

/// <summary>A page of functions, and the memory accesses the decompiler keeps in them that the query asked for.</summary>
public sealed record FieldAccesses
{
    /// <summary>The functions to read over all pages: those named, each once, or every function the program defines.</summary>
    public required int Total { get; init; }

    /// <summary>
    /// The functions this page read, from its offset in entry order, so the next page starts at the offset plus this. Fewer
    /// than asked when the server stopped the page early, which <see cref="StoppedBy"/> names.
    /// </summary>
    public required int FunctionsRead { get; init; }

    /// <summary>
    /// Why the page ended before its limit: <c>time</c>, <c>rows</c>, or <c>decompiler</c> when the server's decompiler could
    /// not be brought back. <c>null</c> when it read what was asked.
    /// </summary>
    public required string? StoppedBy { get; init; }

    /// <summary>The accesses kept, by function entry, then instruction, then offset.</summary>
    public required IReadOnlyList<FieldAccess> Accesses { get; init; }

    /// <summary>The functions read that did not decompile, so have no accesses here.</summary>
    public required IReadOnlyList<FieldAccessFailure> Failures { get; init; }
}

/// <summary>What an instruction does with the memory at a base plus an offset.</summary>
public enum FieldAccessKind
{
    /// <summary>It reads the memory.</summary>
    Read,

    /// <summary>It writes the memory.</summary>
    Write,

    /// <summary>
    /// It passes the address itself to a call, stores it or returns it, so the access is made elsewhere. Only where a
    /// constant was added to the base: the base alone is passed wherever the whole object is. A query that names neither a
    /// base nor an offset gets these only where the decompiler types the value a pointer.
    /// </summary>
    Address,
}

/// <summary>One memory access the decompiler keeps: the instruction, what its address is made from, and how far from that.</summary>
public sealed record FieldAccess
{
    /// <summary>
    /// The instruction that makes the access: the one in a branch's delay slot where it sits there, though the decompiler
    /// puts the access at the branch.
    /// </summary>
    public required string Address { get; init; }

    /// <summary>The entry of the function holding it.</summary>
    public required string FunctionEntry { get; init; }

    /// <summary>That function's name, qualified.</summary>
    public required string FunctionName { get; init; }

    /// <summary>Whether it reads, writes, or hands the address on.</summary>
    public required FieldAccessKind Kind { get; init; }

    /// <summary>
    /// What the address is made from: a register or stack location as the function has it at entry (<c>ECX</c>,
    /// <c>Stack[0x4]</c>), what memory holds at another base or at a fixed address (<c>*(ECX+0x4)</c>,
    /// <c>*(0x404300)</c>), or a call's result (<c>call(00401020)</c>). <c>null</c> where the decompiler makes the address
    /// some other way, as a join of two values or arithmetic, and where it started as a constant or a number a call or a
    /// store between may have replaced, as a local that starts null and a call sets through its address, or is what memory
    /// holds past such a value: <see cref="BaseMayHaveChanged"/> is then set, and <see cref="Offset"/> is the field's, plus
    /// the start where that is a constant.
    /// </summary>
    public required string? Base { get; init; }

    /// <summary>The decompiler's name for the base, such as <c>param_1</c>, or <c>null</c> where it has none.</summary>
    public required string? Variable { get; init; }

    /// <summary>
    /// The offset from the base, which can be negative. Where the address started as a constant that is no null, the address
    /// as a search gives it: a 32-bit one with its top bit set is no negative.
    /// </summary>
    public required long Offset { get; init; }

    /// <summary>
    /// Bytes the instruction at <see cref="Address"/> reads or writes there, by its own p-code; 0 for
    /// <see cref="FieldAccessKind.Address"/>. Where the decompiler splits what an instruction reads, a row is one piece.
    /// </summary>
    public required int Size { get; init; }

    /// <summary>A term that is no constant was added too, as an array index is: <see cref="Offset"/> is where element 0 is.</summary>
    public required bool IsIndexed { get; init; }

    /// <summary>
    /// The base is taken through a value the decompiler says a call or a store between may have changed. With no base, a value
    /// the address is made from was, on one of the ways a join of values takes in.
    /// </summary>
    public required bool BaseMayHaveChanged { get; init; }

    /// <summary>
    /// The other instructions whose bytes the decompiler reads or writes with this one's as one value, as two halves of a
    /// 64-bit field on a 32-bit target are; each is a row of its own. Empty where the access is this instruction's alone.
    /// </summary>
    public required IReadOnlyList<string> MergedWith { get; init; }

    /// <summary>
    /// The decompiler reads or writes more here than the instruction does, and which of those bytes are the instruction's
    /// could not be told: <see cref="Offset"/> and <see cref="Size"/> are the decompiler's.
    /// </summary>
    public required bool IsWiderThanInstruction { get; init; }
}

/// <summary>A function a page of <see cref="FieldAccesses"/> read that did not decompile.</summary>
public sealed record FieldAccessFailure
{
    /// <summary>The function's entry.</summary>
    public required string FunctionEntry { get; init; }

    /// <summary>Its name, qualified.</summary>
    public required string FunctionName { get; init; }

    /// <summary>Why it has no accesses.</summary>
    public required string Error { get; init; }
}

/// <summary>What an address is. A null block or function is an answer here, not a failure.</summary>
public sealed record AddressDescription
{
    /// <summary>The address as the server prints it, the way <see cref="FunctionEntry"/> and every list print one.</summary>
    public required string Address { get; init; }

    /// <summary>
    /// The name of the memory block holding it, or <c>null</c> if none does: nothing is mapped there, or it is
    /// the <c>EXTERNAL:</c> address of an import, which is not in memory.
    /// </summary>
    public required string? MemoryBlock { get; init; }

    /// <summary>The function whose body holds it, or <c>null</c> if none does.</summary>
    public required string? FunctionName { get; init; }

    /// <summary>The entry point of <see cref="FunctionName"/>, which is what identifies it.</summary>
    public required string? FunctionEntry { get; init; }

    /// <summary>
    /// What the listing holds there: <c>"instruction"</c>, <c>"data"</c> for defined data, or <c>"undefined"</c> for
    /// bytes nothing defines. <c>null</c> where nothing can be, as for <see cref="MemoryBlock"/>, and from a server
    /// older than this client, which does not say.
    /// </summary>
    public string? CodeUnit { get; init; }

    /// <summary>Where that instruction or data item starts: below <see cref="Address"/> when the address is inside it.</summary>
    public string? CodeUnitStart { get; init; }

    /// <summary>
    /// Where the last byte of the run asked about lies, printed as <see cref="Address"/> is; <c>null</c> where the call gave no
    /// length, and where the run goes past the end of its address space.
    /// </summary>
    public string? LastAddress { get; init; }
}

/// <summary>A single disassembled machine instruction from the program listing.</summary>
public sealed record GhidraInstruction
{
    /// <summary>The instruction's address, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>The mnemonic, e.g. <c>"mov.l"</c> (Ghidra's <c>getMnemonicString()</c>).</summary>
    public required string Mnemonic { get; init; }

    /// <summary>The full instruction text including operands, e.g. <c>"mov.l @r4,r1"</c>.</summary>
    public required string Representation { get; init; }

    /// <summary>The instruction's encoded bytes.</summary>
    public required byte[] Bytes { get; init; }

    /// <summary>The instruction length in bytes.</summary>
    public required int Length { get; init; }

    /// <summary>
    /// <see cref="Representation"/> with what moves with the code replaced by <c>ADDR</c>: whatever Ghidra
    /// prints as an address, and a value read relative to the program counter. <c>bsr 0x00001020</c> becomes
    /// <c>bsr ADDR</c> and <c>mov.l @(0x1028,pc),r1</c> becomes <c>mov.l @(ADDR,pc),r1</c>.
    /// </summary>
    public required string MaskedRepresentation { get; init; }

    /// <summary>
    /// The places in the stack frame its operands refer to, one for each stack reference analysis recorded on them, in
    /// operand order, with the variable of the function holding it that holds the place, as
    /// <see cref="FunctionDetail.Locals"/> and <see cref="FunctionDetail.Parameters"/> give it: the text gives a register
    /// and an offset, <c>[EBP + -0x4c]</c>, where the frame says <c>Stack[-0x50]:4</c>. Empty outside a function, where
    /// analysis recorded no stack reference, and from an older server.
    /// </summary>
    public IReadOnlyList<ListedStackVariable> StackVariables { get; init; } = [];

    /// <summary>
    /// The constants in its operands, in operand order, as <see cref="Representation"/> prints them: <c>0x10</c>,
    /// <c>-0x1</c>. A scalar with a register beside it is a displacement, <c>[EBP + -0x4]</c>, and one whose operand
    /// analysis made a reference from is an address, so neither is here. Empty from an older server.
    /// </summary>
    public IReadOnlyList<string> Constants { get; init; } = [];

    /// <summary>
    /// Its operands, in operand order, each with what <see cref="MaskedRepresentation"/> masks it for, so a reader
    /// that masks the text itself can. Empty from an older server, and for an instruction with no operands.
    /// </summary>
    public IReadOnlyList<ListedOperand> Operands { get; init; } = [];
}

/// <summary>A place in the stack frame a listed instruction refers to, and the frame variable that holds it.</summary>
/// <param name="FrameOffset">
/// Where the reference points, counted from the stack pointer at the function's entry as a variable's
/// <see cref="GhidraVariable.Storage"/> counts: -0x50 for <c>Stack[-0x50]:4</c>. It is the reference's own, so one into
/// the middle of a variable is not that variable's start: <c>[EBP + -0x40]</c> into a 64-byte buffer at
/// <c>Stack[-0x50]</c> is -0x44.
/// </param>
/// <param name="Name">The name of the frame variable whose bytes hold the place, or <c>null</c> where none does.</param>
/// <param name="Storage">
/// That variable's <see cref="GhidraVariable.Storage"/>, <c>Stack[-0x50]:64</c>, which ties the place to one of
/// <see cref="FunctionDetail.Locals"/> or <see cref="FunctionDetail.Parameters"/>; <c>null</c> where no variable holds it.
/// </param>
public sealed record ListedStackVariable(long FrameOffset, string? Name, string? Storage);

/// <summary>One operand of a listed instruction, and what moves with the code in it.</summary>
/// <param name="Text">The operand as the listing prints it.</param>
/// <param name="IsAddress">It prints an address, which <see cref="GhidraInstruction.MaskedRepresentation"/> replaces with <c>ADDR</c>: a jump or call target among them.</param>
/// <param name="IsPcRelative">It names the program counter beside a number, which is masked too: the address it resolves to. An operand that only names the register, as the return <c>pop {pc}</c> does, is not.</param>
/// <param name="IsFlowTarget">
/// Analysis recorded a jump or a call from this operand. It says where the flow goes, not what is masked: a register
/// the analysis resolved a computed call through, <c>jsr @r1</c> or <c>CALL R8</c>, has it and keeps its text, and a
/// computed jump analysis did not resolve has none.
/// </param>
public sealed record ListedOperand(string Text, bool IsAddress, bool IsPcRelative, bool IsFlowTarget)
{
    /// <summary>
    /// What Ghidra prints before it: after the mnemonic and a space for the first operand, after the operand before
    /// for the others, as <c>,</c> in <c>r0,r1</c>. It can hold a bracket no operand's text has, as the one AVR32's
    /// <c>RCALL</c> prints before its displacement. Empty from an older server.
    /// </summary>
    public string SeparatorBefore { get; init; } = "";

    /// <summary>The operand as <see cref="GhidraInstruction.MaskedRepresentation"/> prints it. Empty from an older server.</summary>
    public string MaskedText { get; init; } = "";
}

/// <summary>Instructions read from the listing, and how far the read went before the first of them.</summary>
public sealed record ListingRead
{
    /// <summary>The instructions, in address order.</summary>
    public required IReadOnlyList<GhidraInstruction> Instructions { get; init; }

    /// <summary>
    /// In a read in address order, how many bytes lie between the address and the first instruction: 0 when one
    /// starts there. <c>null</c> when nothing was read, in a read of a whole function, whose first instruction can lie
    /// below the address, and from a server older than this client.
    /// </summary>
    public required ulong? SkippedBytes { get; init; }
}

/// <summary>
/// The body a function made at an address would have, where no function holds it, worked out with nothing written
/// (<see cref="GhidraClient.GetFlowBodyAsync"/>).
/// </summary>
public sealed record FlowBody
{
    /// <summary>
    /// The entry of the function whose body holds the address, or <c>null</c> when none does. Nothing else is
    /// filled then: its instructions are <see cref="GhidraClient.GetInstructionsAsync"/>'s.
    /// </summary>
    public string? HeldBy { get; init; }

    /// <summary>Where flow was followed from: the address asked, without the low bit a language keeps its instruction set in.</summary>
    public required string Entry { get; init; }

    /// <summary>
    /// The runs of addresses in the body, ascending, as <see cref="GhidraClient.DefineFunctionAsync"/> would make them, but
    /// for code that only jumps away and that Ghidra takes for a stub, which is followed through its jump where that call makes a
    /// thunk of it.
    /// </summary>
    public required IReadOnlyList<AddressRange> Body { get; init; }

    /// <summary>Addresses in the body, as a function's size.</summary>
    public ulong Size { get; init; }

    /// <summary>
    /// The body's instructions in address order, each with <see cref="GhidraInstruction.StackVariables"/> empty: no function
    /// holds them, so there is no frame to name. One the listing does not hold was decoded from the bytes.
    /// </summary>
    public required IReadOnlyList<GhidraInstruction> Instructions { get; init; }

    /// <summary>How many of <see cref="Instructions"/> the listing does not hold.</summary>
    public int DecodedInstructions { get; init; }

    /// <summary>The functions the body calls, by name, as <see cref="GhidraFunction.Calls"/>; a call to code no function holds is not among them.</summary>
    public required IReadOnlyList<string> Calls { get; init; }

    /// <summary>The entry of each function in <see cref="Calls"/>, at the same index.</summary>
    public required IReadOnlyList<string> CallEntries { get; init; }

    /// <summary>The walk ended at its instruction limit with flow still to follow, and the body is short of it.</summary>
    public bool Truncated { get; init; }

    /// <summary>
    /// Where flow went on and could not be followed, ascending: bytes that decode to nothing, memory that is not
    /// there, or what the listing already holds as data or as another instruction. The body ends short of each.
    /// </summary>
    public IReadOnlyList<DecodingStop> DecodingStopped { get; init; } = [];
}

/// <summary>An instruction decoded from the program's bytes with nothing written, and what the listing holds there.</summary>
public sealed record DecodedInstruction
{
    /// <summary>The address it starts at, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>The mnemonic, e.g. <c>"fadd"</c>.</summary>
    public required string Mnemonic { get; init; }

    /// <summary>
    /// The full instruction text, as the listing writes it, e.g. <c>"fadd fr2,fr1"</c>. An instruction in a branch's delay
    /// slot is marked, <c>"_nop"</c> for <c>"nop"</c>, where the walk passed the branch, or, under the program's own
    /// language, where the listing holds it in a slot. A slot whose branch the walk did not read is unmarked otherwise:
    /// under another language, or where the listing holds no instruction there.
    /// </summary>
    public required string Representation { get; init; }

    /// <summary>The instruction's encoded bytes.</summary>
    public required byte[] Bytes { get; init; }

    /// <summary>Ghidra's flow type name: <c>FALL_THROUGH</c>, <c>CONDITIONAL_JUMP</c>, <c>TERMINATOR</c> and so on.</summary>
    public required string Flow { get; init; }

    /// <summary>
    /// What the listing holds at <see cref="Address"/>: <c>same</c>, this instruction, by its text and length;
    /// <c>other_instruction</c>, another one starting there, as is a slot read unmarked where the listing marks it;
    /// <c>inside_instruction</c>, one that starts earlier; <c>data</c>, defined data; <c>undefined</c>, nothing.
    /// </summary>
    public required string InListing { get; init; }
}

/// <summary>Instructions decoded in address order, and where and why decoding stopped.</summary>
public sealed record InstructionDecoding
{
    /// <summary>The language the bytes were decoded under.</summary>
    public required string LanguageId { get; init; }

    /// <summary>The instructions, in address order.</summary>
    public required IReadOnlyList<DecodedInstruction> Instructions { get; init; }

    /// <summary>
    /// Where the next instruction would have started, as the address that decodes on from there; empty when the last
    /// one ends the address space. Under a language that keeps its instruction set in an address's low bit, a walk
    /// asked for at an odd address stops at an odd one, while each instruction carries the even address it occupies;
    /// the language can be the program's own or one named in the call. A count can end a walk on a branch, and then
    /// this is the branch's delay slot.
    /// </summary>
    public required string StoppedAt { get; init; }

    /// <summary>
    /// Why none was decoded at <see cref="StoppedAt"/>: <c>count</c>, as many as asked; <c>undecodable</c>, the bytes
    /// encode no instruction of the language; <c>no_bytes</c>, no initialized memory, or too few bytes left.
    /// </summary>
    public required string StopReason { get; init; }
}

/// <summary>
/// One instruction in full: its operands (structured) and its raw PCode. The
/// deeper decompiler IR (high PCode / HighFunction) is intentionally not bridged —
/// reach it with <see cref="GhidraClient.RunScriptAsync"/>.
/// </summary>
public sealed record GhidraInstructionDetail
{
    /// <summary>The instruction's address, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>The mnemonic.</summary>
    public required string Mnemonic { get; init; }

    /// <summary>The full instruction text.</summary>
    public required string Representation { get; init; }

    /// <summary>The encoded bytes.</summary>
    public required byte[] Bytes { get; init; }

    /// <summary>Length in bytes.</summary>
    public required int Length { get; init; }

    /// <summary>The structured operands.</summary>
    public required IReadOnlyList<Operand> Operands { get; init; }

    /// <summary>The raw PCode operations the instruction lifts to.</summary>
    public required IReadOnlyList<PcodeOp> Pcode { get; init; }
}

/// <summary>One operand of an instruction.</summary>
public sealed record Operand
{
    /// <summary>Operand index within the instruction.</summary>
    public required int Index { get; init; }

    /// <summary>How the operand renders, e.g. <c>"@r4"</c>, <c>"0x10"</c>.</summary>
    public required string Representation { get; init; }

    /// <summary>Ghidra's <c>OperandType</c> flags as text (e.g. <c>"register"</c>, <c>"scalar | address"</c>).</summary>
    public required string Type { get; init; }

    /// <summary>Register name when the operand is a register; otherwise empty.</summary>
    public required string Register { get; init; }

    /// <summary>Whether the operand carries a scalar constant.</summary>
    public required bool HasScalar { get; init; }

    /// <summary>The scalar value, when <see cref="HasScalar"/>.</summary>
    public required long Scalar { get; init; }
}

/// <summary>One raw PCode operation — Ghidra's low-level IR for an instruction.</summary>
public sealed record PcodeOp
{
    /// <summary>The op's mnemonic, e.g. <c>"COPY"</c>, <c>"INT_ADD"</c>, <c>"LOAD"</c>.</summary>
    public required string Mnemonic { get; init; }

    /// <summary>The output varnode as text, or empty when the op has no output.</summary>
    public required string Output { get; init; }

    /// <summary>The input varnodes as text.</summary>
    public required IReadOnlyList<string> Inputs { get; init; }
}

/// <summary>Bytes read from program memory, and where to go on from.</summary>
public sealed record MemoryRead
{
    /// <summary>The bytes, fewer than asked for only where readable memory ends.</summary>
    public required byte[] Bytes { get; init; }

    /// <summary>
    /// The address just past <see cref="Bytes"/>, or <c>null</c> when the read came back short, reached the top of
    /// its address space, or came from a server older than this client, which cannot say.
    /// </summary>
    public required string? NextAddress { get; init; }
}
