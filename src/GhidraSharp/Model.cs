namespace Const24.GhidraSharp;

// Public, documented result types for the GhidraSharp API — the whole public
// surface. The gRPC wire types (Const24.GhidraSharp.Protocol.*) never leak out
// of GhidraClient. A record carries a Ghidra* prefix only where its bare name
// would collide in a consumer's namespace (Function, Symbol, Instruction, ...).

/// <summary>Information about the Ghidra instance the server is running.</summary>
public sealed record ServerInfo
{
    /// <summary>The Ghidra release version, e.g. <c>"12.1"</c> (Ghidra's <c>Application.getApplicationVersion()</c>).</summary>
    public required string GhidraVersion { get; init; }

    /// <summary>The GhidraSharpServer's own version, e.g. <c>"0.2.0"</c> (empty if the server predates this field).
    /// Compare with your installed client package version to catch a client/server skew.</summary>
    public string ServerVersion { get; init; } = "";

    /// <summary>Whether a script held the engine when the server answered. A ping does not wait for the engine, so this can tell
    /// a script from a call stuck holding it. <c>false</c> from a server that predates this field.</summary>
    public bool ScriptRunning { get; init; }
}

/// <summary>What made <see cref="GhidraServer"/> pick the server it runs, strongest first.</summary>
public enum ServerSource
{
    /// <summary><see cref="GhidraServerOptions.ServerDirectory"/>.</summary>
    ServerDirectoryOption,

    /// <summary><see cref="GhidraServerOptions.ArgFile"/>.</summary>
    ArgFileOption,

    /// <summary>The <c>GHIDRASHARP_SERVER_DIR</c> environment variable, which wins over the folder beside the app.</summary>
    EnvironmentVariable,

    /// <summary>A <c>ghidrasharp-server</c> folder beside the app.</summary>
    BesideApp,

    /// <summary>Nothing named one and none is beside the app, so a start would fail.</summary>
    NotFound,
}

/// <summary>Which server a launch would run and why. Nothing else says so: the losers are passed over without a word.</summary>
/// <param name="Source">What made this the one.</param>
/// <param name="Path">The server directory or argfile, or <c>null</c> when none was found.</param>
/// <param name="PassedOver">Every other server that was on offer, strongest first. One folder reached two ways is one server.</param>
public sealed record ServerLocation(ServerSource Source, string? Path, IReadOnlyList<string> PassedOver);

/// <summary>
/// Summary of an open <em>program</em> — Ghidra's term for a single loaded binary
/// together with its disassembly and analysis.
/// </summary>
public sealed record ProgramInfo
{
    /// <summary>The program's name in Ghidra (typically the imported file name).</summary>
    public required string Name { get; init; }

    /// <summary>
    /// Ghidra language/compiler-spec id describing the processor, e.g.
    /// <c>"SuperH:BE:32:SH-2A"</c> (processor:endianness:size:variant).
    /// </summary>
    public required string LanguageId { get; init; }

    /// <summary>
    /// The address the binary is loaded at, as hex — the same shape as every other address in this
    /// API, so it can be passed straight to any address parameter. For arithmetic (rebasing a file
    /// offset), parse it: <c>ulong.Parse(info.ImageBase, NumberStyles.HexNumber, CultureInfo.InvariantCulture)</c>.
    /// </summary>
    public required string ImageBase { get; init; }

    /// <summary>
    /// Functions this program defines, the ones <see cref="GhidraClient.ListFunctionsAsync"/> returns.
    /// Imported functions are not counted, nor the placeholder a loader makes for one:
    /// <see cref="GhidraClient.ListImportsAsync"/> has those.
    /// </summary>
    public required int FunctionCount { get; init; }

    /// <summary>
    /// The Ghidra version that created this program's database, as the program itself records it, or <c>null</c> if it
    /// does not say. On a project made earlier it can differ from the version running now, <see cref="GhidraServer.Info"/>.
    /// </summary>
    public string? CreatedWith { get; init; }

    /// <summary>
    /// The compiler spec the program carries, e.g. <c>"windows"</c> or <c>"default"</c>. The language
    /// id names the processor; this decides calling conventions.
    /// </summary>
    public required string CompilerSpec { get; init; }

    /// <summary>Whether this open ran Ghidra's analyzers. False when reopening a saved project.</summary>
    public required bool Analyzed { get; init; }

    /// <summary>
    /// Functions the loader defined on its own, counted the same way, before any analyzer ran — equal to
    /// <see cref="FunctionCount"/> when <see cref="Analyzed"/> is false. The two together say
    /// whether analysis is what found the functions, which for a raw image is the whole question.
    /// </summary>
    public required int FunctionsBeforeAnalysis { get; init; }

    /// <summary>What this import's entry came to; <c>null</c> on a reopen and on an image nothing placed.</summary>
    public PlacedEntry? Entry { get; init; }

    /// <summary>
    /// Whether the raw loader placed this program. A stated language does not say so: a file with a format of its
    /// own goes through that format's loader whatever language is named.
    /// </summary>
    public bool RawImage { get; init; }

    /// <summary>
    /// Instructions in the listing. Two imports of one image under one plan agree on this exactly, where their
    /// references may differ by a row or two.
    /// </summary>
    public long InstructionCount { get; init; }

    /// <summary>What an import's plan came to; <c>null</c> on a reopen.</summary>
    public ImportReport? ImportReport { get; init; }
}

/// <summary>What an import is told beyond where the image runs. Nothing here can be changed by reopening.</summary>
public sealed record ImportPlan
{
    /// <summary>
    /// Ranges and what the caller claims of them, applied after the rebase and before the entry is decoded. A range
    /// on file-backed bytes is split and takes its permissions exactly there; on a raw image, whose one block is
    /// writable, this is what lets the decompiler read literal pools and jump tables as constants. Anything that
    /// fits neither that nor an unmapped range refuses the import.
    /// </summary>
    public IReadOnlyList<MemoryRange> MemoryPlan { get; init; } = [];

    /// <summary>Analyzer name to on or off. An unknown name refuses the import, which Ghidra's options would not.</summary>
    public IReadOnlyDictionary<string, bool> AnalyzerOptions { get; init; } = new Dictionary<string, bool>();

    /// <summary>Addresses to decode before analysis, for code nothing reaches yet. No function is made at them.</summary>
    public IReadOnlyList<string> CodeSeeds { get; init; } = [];

    /// <summary>Functions to make after analysis, highest first, for code it already decoded.</summary>
    public IReadOnlyList<FunctionSeed> FunctionSeeds { get; init; } = [];
}

/// <summary>One range of an <see cref="ImportPlan"/>.</summary>
public sealed record MemoryRange
{
    /// <summary>What the range is called in the memory map.</summary>
    public required string Name { get; init; }

    /// <summary>Where it starts, as hex.</summary>
    public required string Start { get; init; }

    /// <summary>How many bytes it has.</summary>
    public required ulong Size { get; init; }

    /// <summary>
    /// Where its bytes are in the file. On a range the image already covers this is a check; on an unmapped one it
    /// places those file bytes there, and <c>null</c> makes a window with no bytes.
    /// </summary>
    public ulong? FileOffset { get; init; }

    /// <summary>Some of r, w and x, in that order. Stated every time: read-only changes what decompiled code says.</summary>
    public required string Permissions { get; init; }
}

/// <summary>A function an import is to make.</summary>
public sealed record FunctionSeed
{
    /// <summary>Its entry, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>Its name; empty leaves that to Ghidra.</summary>
    public string Name { get; init; } = "";
}

/// <summary>What an <see cref="ImportPlan"/> came to.</summary>
public sealed record ImportReport
{
    /// <summary>What the plan does that it may not mean to.</summary>
    public required IReadOnlyList<string> Warnings { get; init; }

    /// <summary>One row per analyzer the plan named.</summary>
    public required IReadOnlyList<AnalyzerOutcome> Analyzers { get; init; }

    /// <summary>One row per seed. A failed seed leaves the import standing.</summary>
    public required IReadOnlyList<SeedOutcome> Seeds { get; init; }
}

/// <summary>One analyzer an <see cref="ImportPlan"/> named.</summary>
public sealed record AnalyzerOutcome
{
    /// <summary>The analyzer's name.</summary>
    public required string Name { get; init; }

    /// <summary>On or off, as asked.</summary>
    public required bool Enabled { get; init; }

    /// <summary><c>set</c>, or <c>not_applicable</c> when the analyzer declines this program and the setting would mean nothing.</summary>
    public required string Status { get; init; }
}

/// <summary>What one seed came to.</summary>
public sealed record SeedOutcome
{
    /// <summary><c>function</c> or <c>code</c>.</summary>
    public required string Kind { get; init; }

    /// <summary>The address as stated.</summary>
    public required string Address { get; init; }

    /// <summary><c>created</c>, <c>decoded</c>, <c>existing</c>, <c>named</c> where a function already there took the stated name, or <c>failed</c>.</summary>
    public required string Outcome { get; init; }

    /// <summary>On <c>failed</c>, a code: one of <c>define_function</c>'s refusals, <c>bad_address</c> or <c>undecodable</c>.</summary>
    public string? Reason { get; init; }

    /// <summary>On <c>failed</c>, the same in words.</summary>
    public string? Detail { get; init; }

    /// <summary>The function's name, on <c>created</c>, <c>existing</c> and <c>named</c>.</summary>
    public string? Name { get; init; }

    /// <summary>The function this one was cut out of, when it was.</summary>
    public string? CarvedFrom { get; init; }

    /// <summary>On <c>named</c>, the name it took the place of. <c>null</c> when that was Ghidra's placeholder, which nothing chose.</summary>
    public string? ReplacedName { get; init; }
}

/// <summary>
/// What an import's entry came to, read from the listing once analysis was done. A stated entry with nothing
/// decoded refuses the import, so <see cref="Decoded"/> can be false only on one defaulted to the image base.
/// </summary>
public sealed record PlacedEntry
{
    /// <summary>Where disassembly started, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>True when the caller named this address, false when it defaulted to the image base.</summary>
    public required bool Stated { get; init; }

    /// <summary>Whether an instruction stands there.</summary>
    public required bool Decoded { get; init; }

    /// <summary>Whether a function starts there.</summary>
    public required bool FunctionCreated { get; init; }
}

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
}

/// <summary>
/// A cross-reference ("xref") — a directed link from one address to another that
/// Ghidra recorded during analysis, such as a call, a jump, or a data access.
/// </summary>
public sealed record GhidraReference
{
    /// <summary>The address the reference originates from, as hex.</summary>
    public required string FromAddress { get; init; }

    /// <summary>The address the reference points to, as hex.</summary>
    public required string ToAddress { get; init; }

    /// <summary>
    /// Ghidra's reference-type name (the <c>RefType</c>), e.g.
    /// <c>"UNCONDITIONAL_CALL"</c>, <c>"CONDITIONAL_JUMP"</c>, <c>"READ"</c>, <c>"DATA"</c>.
    /// </summary>
    public required string ReferenceType { get; init; }

    /// <summary>Whether this reference is a call (any flavour of call <c>RefType</c>).</summary>
    public required bool IsCall { get; init; }

    /// <summary>Whether this reference is a jump/branch.</summary>
    public required bool IsJump { get; init; }

    /// <summary>Whether this reference is a data access (read/write/pointer) rather than control flow.</summary>
    public required bool IsData { get; init; }

    /// <summary>
    /// Index of the instruction operand the reference is attached to, or <c>-1</c>
    /// for a mnemonic-level reference (Ghidra's <c>CodeUnit.MNEMONIC</c>).
    /// </summary>
    public required int OperandIndex { get; init; }

    /// <summary>Whether this is the primary reference from that source address/operand.</summary>
    public required bool IsPrimary { get; init; }
}

/// <summary>
/// A symbol — a name bound to an address in the program (a function name, a
/// label, a parameter, a global variable, …). Renaming one is how a finding gets
/// recorded back onto the program.
/// </summary>
public sealed record GhidraSymbol
{
    /// <summary>The symbol's name.</summary>
    public required string Name { get; init; }

    /// <summary>The address the symbol is bound to, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>Ghidra's symbol type, e.g. <c>"Function"</c>, <c>"Label"</c>, <c>"Parameter"</c>, <c>"Global"</c>.</summary>
    public required string SymbolType { get; init; }

    /// <summary>
    /// Where the name came from (Ghidra's <c>SourceType</c>): <c>"USER_DEFINED"</c>,
    /// <c>"IMPORTED"</c>, <c>"ANALYSIS"</c>, or <c>"DEFAULT"</c> (auto-generated).
    /// </summary>
    public required string Source { get; init; }

    /// <summary>Whether this is the primary symbol at its address (the one shown by default).</summary>
    public required bool IsPrimary { get; init; }

    /// <summary>Whether the symbol lives in the global namespace (vs. a function/local namespace).</summary>
    public required bool IsGlobal { get; init; }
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

/// <summary>A defined data item in the program (a value Ghidra has typed at an address).</summary>
public sealed record DataItem
{
    /// <summary>The data's address, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>The data type's display name, e.g. <c>"float"</c>, <c>"char[16]"</c>.</summary>
    public required string DataType { get; init; }

    /// <summary>Length in bytes.</summary>
    public required int Length { get; init; }

    /// <summary>Ghidra's default value representation (e.g. <c>"1.5"</c>, <c>"0x1234"</c>, a string literal).</summary>
    public required string Value { get; init; }

    /// <summary>Whether the data is a pointer.</summary>
    public required bool IsPointer { get; init; }

    /// <summary>When <see cref="IsPointer"/>, the address it points to (hex); otherwise empty.</summary>
    public required string PointerTarget { get; init; }

    /// <summary>False when there is no defined data at the requested address.</summary>
    public required bool Defined { get; init; }
}

/// <summary>
/// A defined string that matched a substring search, together with the addresses that
/// reference it — the "concept → code" bridge: search by the text you know (a filename,
/// a key, a message) and get straight to the sites that consume it.
/// </summary>
public sealed record FoundString
{
    /// <summary>The string's address, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>The string's text (Ghidra's value representation, or its <c>s_</c>/<c>u_</c> label as a fallback).</summary>
    public required string Text { get; init; }

    /// <summary>Whether the match is a Unicode string (<c>u_</c>) rather than ASCII (<c>s_</c>).</summary>
    public required bool IsUnicode { get; init; }

    /// <summary>The distinct from-addresses that reference this string (its xref sites).</summary>
    public required IReadOnlyList<string> XrefFrom { get; init; }
}

/// <summary>
/// What a string search found, and whether it found everything. The two travel together because a
/// capped result and a complete one are indistinguishable from the matches alone — and a survey
/// that cannot tell them apart silently concludes a string is absent.
/// </summary>
public sealed record StringSearch
{
    /// <summary>The matching strings, in address order.</summary>
    public required IReadOnlyList<FoundString> Matches { get; init; }

    /// <summary>True when another match exists past the limit; raise the limit or narrow the search.</summary>
    public required bool Truncated { get; init; }
}

/// <summary>A data type known to the program (a struct, enum, typedef, pointer, built-in, …).</summary>
public sealed record GhidraDataType
{
    /// <summary>The type's name.</summary>
    public required string Name { get; init; }

    /// <summary>Its display name (how it renders in listings).</summary>
    public required string DisplayName { get; init; }

    /// <summary>Its category path, e.g. <c>"/MyStructs/Header"</c>.</summary>
    public required string Path { get; init; }

    /// <summary>Kind: <c>Structure</c>, <c>Enum</c>, <c>TypeDef</c>, <c>Union</c>, <c>Pointer</c>, <c>Array</c>, <c>BuiltIn</c>, or <c>Other</c>.</summary>
    public required string Kind { get; init; }

    /// <summary>Length in bytes, or <c>-1</c> for a dynamically-sized type.</summary>
    public required int Length { get; init; }
}

/// <summary>What <see cref="GhidraClient.ApplyDataTypeAsync"/> would take at an address, with nothing written.</summary>
public sealed record DataTypePreview
{
    /// <summary>The defined data it would take, in the form of <see cref="AppliedDataType.Replaced"/>.</summary>
    public string? Replaced { get; init; }

    /// <summary>What its bytes hold: <c>instruction</c>, <c>data</c> or <c>none</c>.</summary>
    public required string Displaced { get; init; }

    /// <summary>The lowest instruction it would clear, which can start past the address asked about.</summary>
    public string? FirstInstruction { get; init; }
}

/// <summary>
/// A data type applied at an address, together with the one it displaced. The displaced type is
/// almost always the analyzer's rather than an analyst's, so nothing else records it: after the call
/// it is simply gone.
/// </summary>
public sealed record AppliedDataType
{
    /// <summary>The data now defined at the address.</summary>
    public required DataItem Data { get; init; }

    /// <summary>
    /// The defined data this took, wherever it started: a type's name, with <c> at &lt;address&gt;</c> where it
    /// did not start at this address, <c>, </c> between several and <c> and N more</c> past the first few.
    /// <c>null</c> if it took none.
    /// </summary>
    public string? Replaced { get; init; }

    /// <summary>
    /// The full path of the type that landed, e.g. <c>/MyStructs/Header</c>. A name means whatever the
    /// program's own types made of it, so this is the part that can be looked up again.
    /// </summary>
    public required string ResolvedPath { get; init; }

    /// <summary>
    /// What the bytes the type now covers held: <c>instruction</c>, <c>data</c> or <c>none</c>.
    /// <see cref="Replaced"/> names data and has nothing to say about code.
    /// </summary>
    public required string Displaced { get; init; }
}

/// <summary>The captured output of a <see cref="GhidraClient.RunScriptAsync"/> call.</summary>
public sealed record ScriptOutput
{
    /// <summary>What the program's change events said while the script ran.</summary>
    public ScriptEffects? Effects { get; init; }

    /// <summary>Everything the script wrote to standard out.</summary>
    public required string Stdout { get; init; }

    /// <summary>Everything the script wrote to standard error.</summary>
    public required string Stderr { get; init; }
}

/// <summary>The kind of bookmark, matching Ghidra's built-in bookmark types.</summary>
// Member names travel verbatim as the wire value (SetBookmarkRequest.Type) — see CommentType.
public enum BookmarkType
{
    /// <summary>A note left by the analyst — the default.</summary>
    Note,

    /// <summary>Informational.</summary>
    Info,

    /// <summary>Left by an analyzer.</summary>
    Analysis,

    /// <summary>Something questionable.</summary>
    Warning,

    /// <summary>Something wrong.</summary>
    Error,
}

/// <summary>The kind of comment, matching Ghidra's comment types.</summary>
// Member names travel verbatim as the wire value (SetCommentRequest.Type) —
// renaming one compiles fine and breaks the server contract at runtime.
public enum CommentType
{
    /// <summary>End-of-line comment.</summary>
    Eol,

    /// <summary>Comment before the code unit.</summary>
    Pre,

    /// <summary>Comment after the code unit.</summary>
    Post,

    /// <summary>Plate (banner) comment above a function/block.</summary>
    Plate,

    /// <summary>Repeatable comment (shown at every reference site).</summary>
    Repeatable,
}

/// <summary>The comments of every type at an address.</summary>
public sealed record GhidraComments
{
    /// <summary>End-of-line comment (empty if none).</summary>
    public required string Eol { get; init; }

    /// <summary>Pre comment.</summary>
    public required string Pre { get; init; }

    /// <summary>Post comment.</summary>
    public required string Post { get; init; }

    /// <summary>Plate comment.</summary>
    public required string Plate { get; init; }

    /// <summary>Repeatable comment.</summary>
    public required string Repeatable { get; init; }
}

/// <summary>A bookmark (a marked, categorized note Ghidra keeps at an address).</summary>
public sealed record GhidraBookmark
{
    /// <summary>The bookmarked address, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>The bookmark type, e.g. <c>"Note"</c>, <c>"Analysis"</c>, <c>"Error"</c>.</summary>
    public required string Type { get; init; }

    /// <summary>Its category.</summary>
    public required string Category { get; init; }

    /// <summary>Its comment text.</summary>
    public required string Comment { get; init; }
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

/// <summary>A processor language Ghidra supports. Use <see cref="Id"/> as the languageId when importing a raw binary.</summary>
public sealed record GhidraLanguage
{
    /// <summary>Language/compiler-spec id, e.g. <c>SuperH:BE:32:SH-2A</c>.</summary>
    public required string Id { get; init; }

    /// <summary>Processor name, e.g. <c>SuperH</c>.</summary>
    public required string Processor { get; init; }

    /// <summary>Byte order: <c>big</c> or <c>little</c>.</summary>
    public required string Endian { get; init; }

    /// <summary>Address size in bits, e.g. 32.</summary>
    public required int Size { get; init; }

    /// <summary>Processor variant, e.g. <c>SH-2A</c>.</summary>
    public required string Variant { get; init; }

    /// <summary>Human-readable description.</summary>
    public required string Description { get; init; }
}

/// <summary>
/// A memory block / section of the program — a named, contiguous address range with
/// permissions (Ghidra's <c>MemoryBlock</c>). Lets a caller see the section layout (e.g. a
/// small <c>.text</c> beside a huge <c>.rsrc</c> ⇒ the binary is mostly data, not code) and
/// pick a range to dump with <see cref="GhidraClient.ReadBytesAsync"/>.
/// </summary>
public sealed record GhidraMemoryBlock
{
    /// <summary>The block/section name, e.g. <c>".text"</c>, <c>".rsrc"</c>, <c>"ram"</c>.</summary>
    public required string Name { get; init; }

    /// <summary>Start address, as hex.</summary>
    public required string Start { get; init; }

    /// <summary>End address (inclusive), as hex.</summary>
    public required string End { get; init; }

    /// <summary>Size in bytes.</summary>
    public required ulong Size { get; init; }

    /// <summary>Whether the block has backing bytes (vs. an uninitialized / bss block).</summary>
    public required bool Initialized { get; init; }

    /// <summary>Read permission.</summary>
    public required bool Read { get; init; }

    /// <summary>Write permission.</summary>
    public required bool Write { get; init; }

    /// <summary>Execute permission.</summary>
    public required bool Execute { get; init; }

    /// <summary>Whether it holds bytes of the imported file; a block the processor's definition added does not.</summary>
    public bool FileBacked { get; init; }

    /// <summary>Whether it is in the running program's address space; a file's headers, say, are not.</summary>
    public bool Loaded { get; init; }

    /// <summary>Whether it shares its addresses with another block, in a space of its own.</summary>
    public bool Overlay { get; init; }
}

/// <summary>
/// An imported function or symbol, carrying the library/module it comes from. The
/// import table is the "which crypto/format API does this binary call" view; each
/// import's <see cref="ExternalAddress"/> is what <see cref="GhidraClient.GetReferencesToAsync"/>
/// resolves to the call sites inside the program.
/// </summary>
public sealed record GhidraImport
{
    /// <summary>The import's name below its library, with any namespaces, e.g. <c>"CryptDecrypt"</c> or <c>"std::ostream::put"</c>.</summary>
    public required string Name { get; init; }

    /// <summary>The module/DLL it comes from (Ghidra's <c>getLibraryName()</c>), e.g. <c>"KERNEL32.dll"</c>.</summary>
    public required string Library { get; init; }

    /// <summary>
    /// Placeholder address in Ghidra's EXTERNAL space — always set. This is the address
    /// <see cref="GhidraClient.GetReferencesToAsync"/> takes to find the import's call sites.
    /// </summary>
    public required string ExternalAddress { get; init; }

    /// <summary>The resolved address in the external library, or empty if unknown.</summary>
    public required string ResolvedAddress { get; init; }

    /// <summary>Whether this is an imported function (vs. a data import).</summary>
    public required bool IsFunction { get; init; }

    /// <summary>The original imported name before any rename, or empty.</summary>
    public required string OriginalName { get; init; }

    /// <summary>Stable index of this import within the reply.</summary>
    public required int Ordinal { get; init; }
}

/// <summary>An exported / entry-point symbol — an address the program exposes, with its name.</summary>
public sealed record GhidraExport
{
    /// <summary>The exported entry address, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>The primary symbol name at that address (empty if unnamed).</summary>
    public required string Name { get; init; }
}

/// <summary>One member (field) of a struct or union.</summary>
public sealed record GhidraTypeMember
{
    /// <summary>The member's ordinal within the composite.</summary>
    public required int Ordinal { get; init; }

    /// <summary>Byte offset within the composite; <c>0</c> for every union member (they overlap).</summary>
    public required int Offset { get; init; }

    /// <summary>The member's length in bytes.</summary>
    public required int Length { get; init; }

    /// <summary>The field name; may be empty.</summary>
    public required string FieldName { get; init; }

    /// <summary>The member type's display name, e.g. <c>"DWORD"</c>, <c>"char[16]"</c>.</summary>
    public required string DataType { get; init; }

    /// <summary>The member's comment; empty if none.</summary>
    public required string Comment { get; init; }

    /// <summary>Whether the member is a bit-field.</summary>
    public required bool IsBitfield { get; init; }
}

/// <summary>One constant of an enum type (a name bound to an integer value).</summary>
public sealed record GhidraEnumConstant
{
    /// <summary>The constant's name.</summary>
    public required string Name { get; init; }

    /// <summary>The constant's integer value.</summary>
    public required long Value { get; init; }

    /// <summary>The constant's comment; empty if none.</summary>
    public required string Comment { get; init; }
}

/// <summary>
/// The full member layout of a named data type: struct/union fields with offsets, or
/// enum constants. <see cref="Kind"/> says which — a <see cref="GhidraClient.ListDataTypesAsync"/>
/// entry gives only name/kind/length; this gives the body.
/// </summary>
public sealed record GhidraTypeLayout
{
    /// <summary>
    /// The kind of type: <c>Structure</c>, <c>Union</c>, or <c>Enum</c> — the same vocabulary
    /// <see cref="GhidraDataType.Kind"/> uses, so one literal works against both.
    /// </summary>
    public required string Kind { get; init; }

    /// <summary>The resolved type name.</summary>
    public required string Name { get; init; }

    /// <summary>Total size in bytes.</summary>
    public required int TotalLength { get; init; }

    /// <summary>For an enum, whether its values are signed; <c>false</c> for a struct/union.</summary>
    public required bool IsSigned { get; init; }

    /// <summary>The struct/union members in order; empty for an enum.</summary>
    public required IReadOnlyList<GhidraTypeMember> Members { get; init; }

    /// <summary>The enum constants; empty for a struct/union.</summary>
    public required IReadOnlyList<GhidraEnumConstant> EnumConstants { get; init; }
}

/// <summary>Error raised when the Ghidra server reports a failure for a request.</summary>
public class GhidraException : Exception
{
    /// <summary>Create a <see cref="GhidraException"/> with the server-provided message.</summary>
    public GhidraException(string message) : base(message)
    {
    }

    /// <summary>Create a <see cref="GhidraException"/> wrapping an underlying error.</summary>
    public GhidraException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>A script threw, or could not be started.</summary>
public sealed class GhidraScriptFailedException : GhidraException
{
    internal GhidraScriptFailedException(string message, ScriptEffects? effects) : base(message)
    {
        Effects = effects;
    }

    /// <summary>What it did before it failed, which stands, as nothing around a script rolls it back. <c>null</c> if it never started.</summary>
    public ScriptEffects? Effects { get; }
}

/// <summary>What a program's change events said while a script ran. They carry no actor, so this says what happened and not what was meant.</summary>
public sealed record ScriptEffects
{
    /// <summary>Change event type to how many.</summary>
    public required IReadOnlyDictionary<string, int> Counts { get; init; }

    /// <summary>The kinds whose records hold exact values, and signatures read back at the end.</summary>
    public required IReadOnlyList<ScriptEffectRow> Rows { get; init; }

    /// <summary>
    /// False once the program said to re-read it. A rollback, an undo, a script that turned events off and a new
    /// block all do, so an edit in <see cref="Rows"/> may not stand, and one that does may not be there.
    /// </summary>
    public required bool Complete { get; init; }

    /// <summary>Rows past the cap, which <see cref="Counts"/> still includes.</summary>
    public int RowsDropped { get; init; }
}

/// <summary>One effect a change record could state exactly.</summary>
public sealed record ScriptEffectRow
{
    /// <summary><c>rename</c>, <c>comment</c>, <c>label_added</c>, <c>label_removed</c>, <c>function_added</c>, <c>function_removed</c> or <c>function_signature</c>.</summary>
    public required string Kind { get; init; }

    /// <summary>Where, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>What was there; empty where the record does not say.</summary>
    public required string OldValue { get; init; }

    /// <summary>What is there now; on a signature, as read back at the end.</summary>
    public required string NewValue { get; init; }

    /// <summary>A comment's slot; empty on anything else.</summary>
    public string CommentSlot { get; init; } = "";
}

/// <summary>What a program's call and flow records cannot show. Counts only: none of them says the rest is complete.</summary>
public sealed record FlowGaps
{
    /// <summary>Computed jumps with no known destination; code behind each may be missing.</summary>
    public required int UnresolvedComputedJumps { get; init; }

    /// <summary>Computed calls with no known target.</summary>
    public required int UnresolvedCallSites { get; init; }

    /// <summary>Calls from code in no function, known and with no caller to attach to; over functions, those into them.</summary>
    public required int UnattributedCallRefs { get; init; }
}

/// <summary>
/// The server a <see cref="GhidraServer"/> started died under a call. A client connected any other way can
/// say only that nothing answered; this one watched it go, and says so.
/// </summary>
public sealed class GhidraServerDiedException : GhidraException
{
    internal GhidraServerDiedException(GhidraServer server, string method, Exception innerException)
        : base(Describe(server, method), innerException)
    {
        Server = server;
        ExitCode = server.ExitCode;
        LastOutput = server.LastOutput;
        KilledFor = server.KilledFor;
    }

    /// <summary>The server that died.</summary>
    public GhidraServer Server { get; }

    /// <summary>What its JVM exited with, or <c>null</c> if that could not be read.</summary>
    public int? ExitCode { get; }

    /// <summary>The last lines its JVM printed, which is the only account of why.</summary>
    public string LastOutput { get; }

    /// <summary>Which call this client killed it over, or <c>null</c> if it died by itself.</summary>
    public string? KilledFor { get; }

    private static string Describe(GhidraServer server, string method)
    {
        var exit = server.ExitCode is { } code ? code.ToString(System.Globalization.CultureInfo.InvariantCulture) : "unknown";
        var output = server.LastOutput;
        var how = server.KilledFor is { } reason
            ? $"{reason}, so the GhidraSharpServer process running it was killed (exit code {exit})."
            : $"The GhidraSharpServer process exited under '{method}', with exit code {exit}.";
        return how +
            (output.Length == 0 ? "" : $"{Environment.NewLine}Its last output:{Environment.NewLine}{output}");
    }
}

/// <summary>
/// A function was asked for by a name several functions have, which is common: on a C++ binary about half
/// the functions share one. None was chosen, because the first of them is as likely to be wrong as right.
/// </summary>
/// <param name="name">The name that was asked for.</param>
/// <param name="entries">The entry point of every function with that name.</param>
/// <param name="message">The server's message.</param>
public sealed class AmbiguousFunctionNameException(string name, IReadOnlyList<string> entries, string message)
    : GhidraException(message)
{
    /// <summary>The name that was asked for.</summary>
    public string Name { get; } = name;

    /// <summary>The entry point of every function with that name. Any of them identifies one.</summary>
    public IReadOnlyList<string> Entries { get; } = entries;
}

/// <summary>What <see cref="GhidraClient.DefineFunctionAsync"/> did: a function, or why not, with the program left as it was.</summary>
public sealed record DefineFunctionOutcome
{
    /// <summary>
    /// Why no function was made, or <c>null</c> when one was: <c>not_in_memory</c>, <c>no_bytes</c>, <c>unaligned</c>,
    /// <c>already_a_function</c>, <c>defined_data</c>, <c>inside_instruction</c>, <c>undecodable</c>,
    /// <c>name_refused</c> or <c>not_a_function</c>.
    /// </summary>
    public string? Refusal { get; init; }

    /// <summary>The refusal in words, for a reader.</summary>
    public string? Reason { get; init; }

    /// <summary>Where the function starts.</summary>
    public string? Entry { get; init; }

    /// <summary>What it is called.</summary>
    public string? Name { get; init; }

    /// <summary>The runs of addresses in its body, ascending.</summary>
    public required IReadOnlyList<AddressRange> Body { get; init; }

    /// <summary>How many instructions the body holds.</summary>
    public int InstructionCount { get; init; }

    /// <summary>The entry of the function whose body held this address, or <c>null</c> if none did.</summary>
    public string? CarvedFrom { get; init; }
}

/// <summary>One place a byte pattern matched.</summary>
public sealed record FoundBytes
{
    /// <summary>Where the match starts.</summary>
    public required string Address { get; init; }

    /// <summary>The memory block holding its first byte.</summary>
    public required string Block { get; init; }

    /// <summary>The function whose body holds it, or <c>null</c> if none does.</summary>
    public string? FunctionName { get; init; }

    /// <summary>That function's entry, or <c>null</c>.</summary>
    public string? FunctionEntry { get; init; }
}

/// <summary>A memory block, as a byte search accounts for it.</summary>
public sealed record MemoryBlockExtent
{
    /// <summary>The block's name.</summary>
    public required string Name { get; init; }

    /// <summary>Its start address.</summary>
    public required string Start { get; init; }

    /// <summary>Its size in bytes.</summary>
    public required ulong Size { get; init; }
}

/// <summary>What a byte search found and what it covered, so that finding nothing has a stated scope.</summary>
public sealed record ByteSearchResult
{
    /// <summary>The matches, in address order.</summary>
    public required IReadOnlyList<FoundBytes> Matches { get; init; }

    /// <summary>The first match not returned, to pass as <c>start</c>, or <c>null</c> when none is left.</summary>
    public string? NextStart { get; init; }

    /// <summary>The blocks the search reached.</summary>
    public required IReadOnlyList<MemoryBlockExtent> SearchedBlocks { get; init; }

    /// <summary>How many bytes it looked at.</summary>
    public required ulong SearchedBytes { get; init; }

    /// <summary>Blocks in bounds with no bytes to compare.</summary>
    public required IReadOnlyList<MemoryBlockExtent> SkippedUninitialized { get; init; }

    /// <summary>Blocks in bounds that hold bytes outside the running program's address space.</summary>
    public required IReadOnlyList<MemoryBlockExtent> SkippedNotLoaded { get; init; }

    /// <summary>Blocks in bounds that are views of bytes another block holds, which would otherwise count twice.</summary>
    public required IReadOnlyList<MemoryBlockExtent> SkippedMapped { get; init; }
}
