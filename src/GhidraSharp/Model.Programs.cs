namespace Const24.GhidraSharp;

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

    /// <summary>
    /// The program's path in its project's folders, e.g. <c>"/firmware/target"</c>, as
    /// <see cref="GhidraClient.OpenProgramAsync"/> takes it back; <c>null</c> for a binary opened without a project.
    /// </summary>
    public string? PathInProject { get; init; }

    /// <summary>
    /// Blocks of the processor's definition that a raw image's base moved with it, as an import made by a server
    /// before this was fixed left them: code that reaches the processor's own addresses
    /// resolves to the wrong block there, or to none. Empty for a program imported since, for one whose language places
    /// no blocks, and from an older server. Such a program is cured by importing it again.
    /// </summary>
    public IReadOnlyList<DisplacedBlock> DisplacedBlocks { get; init; } = [];

    /// <summary>
    /// Entry points of the processor's definition that a raw image's base moved with it, as the same imports left
    /// them, under a language that places no blocks too (ARM's vectors among them): their analysis started at the
    /// image's words one base away from where the processor has its entry points, and an import made now does not.
    /// Empty for a program imported since and from an older server. Such a program is cured by importing it again.
    /// </summary>
    public IReadOnlyList<DisplacedEntryPoint> DisplacedEntryPoints { get; init; } = [];
}

/// <summary>A block of the processor's definition that is not where the definition places it.</summary>
public sealed record DisplacedBlock
{
    /// <summary>The block's name, such as a peripheral's.</summary>
    public required string Name { get; init; }

    /// <summary>Where the block starts in this program, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>Where the processor's definition starts it, as hex.</summary>
    public required string DefinedAddress { get; init; }
}

/// <summary>An entry point of the processor's definition that is not where the definition has it.</summary>
public sealed record DisplacedEntryPoint
{
    /// <summary>The definition's label for it, such as a vector's.</summary>
    public required string Label { get; init; }

    /// <summary>Where this program has the entry point, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>Where the processor's definition has it, as hex; this program has no entry point there.</summary>
    public required string DefinedAddress { get; init; }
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

    /// <summary>
    /// Tables of code pointers, such as a vector table: each pointer is decoded before analysis and made a function
    /// after it. Where the language marks an instruction set by the low bit of a code address, as ARM does Thumb, a
    /// pointer with that bit set is decoded in that set, which a code seed cannot say.
    /// </summary>
    public IReadOnlyList<PointerTable> PointerTables { get; init; } = [];

    /// <summary>
    /// Values for fields of the language's context register, set after the memory plan and before anything is decoded:
    /// where a bit of the context names the instruction set and no language variant starts with it set, as PowerPC's
    /// <c>vle</c>, this is what makes the import decode in that set. An entry the language does not take refuses the import.
    /// </summary>
    public IReadOnlyList<ContextValue> Context { get; init; } = [];
}

/// <summary>
/// A value for one field of a language's context register, which decides how bytes decode. It holds from
/// <see cref="Start"/> to <see cref="End"/>, or everywhere the program has memory when both are <c>null</c>; one stated
/// for a range stands over one stated everywhere, and two for one field may not overlap.
/// </summary>
public sealed record ContextValue
{
    /// <summary>The field's name, exactly as the language spells it.</summary>
    public required string Register { get; init; }

    /// <summary>The field's value. One past the field's width is refused.</summary>
    public required ulong Value { get; init; }

    /// <summary>Where the value starts to hold, as hex; <c>null</c> with <see cref="End"/> for everywhere.</summary>
    public string? Start { get; init; }

    /// <summary>The last address the value holds at, as hex.</summary>
    public string? End { get; init; }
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

    /// <summary>
    /// Whether the bytes change without the program writing them, as a peripheral register's do. The decompiler then
    /// assumes no value there, so a loop that waits for a register to change keeps its body; without it the loop reads
    /// as one that never ends. A read whose value the code does not use can still be absent from the C.
    /// </summary>
    public bool Volatile { get; init; }
}

/// <summary>A function an import is to make.</summary>
public sealed record FunctionSeed
{
    /// <summary>Its entry, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>Its name; empty leaves that to Ghidra.</summary>
    public string Name { get; init; } = "";
}

/// <summary>Consecutive code pointers of the program's pointer size and byte order.</summary>
public sealed record PointerTable
{
    /// <summary>Where the first pointer is, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>How many pointers, 1 to 4096.</summary>
    public required int Count { get; init; }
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
    /// <summary><c>function</c>, <c>code</c> or <c>pointer</c>.</summary>
    public required string Kind { get; init; }

    /// <summary>The address as stated; on <c>pointer</c>, where that pointer is.</summary>
    public required string Address { get; init; }

    /// <summary><c>created</c>, <c>decoded</c>, <c>existing</c>, <c>named</c> where a function already there took the stated name, or <c>failed</c>.</summary>
    public required string Outcome { get; init; }

    /// <summary>On <c>failed</c>, a code: one of <c>define_function</c>'s refusals, <c>bad_address</c>, <c>undecodable</c> or, on <c>pointer</c>, <c>no_bytes</c> or <c>null_pointer</c> for a slot that holds 0. On <c>created</c>, <c>name_refused</c> where Ghidra refused the stated name once the function was made, and <c>null</c> otherwise.</summary>
    public string? Reason { get; init; }

    /// <summary>The <see cref="Reason"/> in words.</summary>
    public string? Detail { get; init; }

    /// <summary>The function's name, on <c>created</c>, <c>existing</c> and <c>named</c>.</summary>
    public string? Name { get; init; }

    /// <summary>The function this one was cut out of, when it was.</summary>
    public string? CarvedFrom { get; init; }

    /// <summary>On <c>named</c>, the name it took the place of. <c>null</c> when that was Ghidra's placeholder, which nothing chose.</summary>
    public string? ReplacedName { get; init; }

    /// <summary>On <c>pointer</c>, the code it leads to, with any instruction-set bit taken off.</summary>
    public string? Target { get; init; }

    /// <summary>On <c>pointer</c>: the code it leads to stands under the instruction set an address's low bit names (ARM's Thumb).</summary>
    public bool InstructionSetBit { get; init; }

    /// <summary>On <c>created</c>, the functions Ghidra made beside this one, as <see cref="DefineFunctionOutcome.AlsoMade"/> has them.</summary>
    public IReadOnlyList<MadeFunction> AlsoMade { get; init; } = [];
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

    /// <summary>
    /// Asked for with <c>compareVariants</c>: each other language of this processor, byte order and address size that
    /// decodes encodings this one does not, over one fixed set of 65,536 tried under each. Empty when none does, and
    /// when not asked for.
    /// </summary>
    public IReadOnlyList<VariantGap> NotDecoded { get; init; } = [];
}

/// <summary>What another variant of a language's processor decodes that the language does not, over the encodings tried.</summary>
public sealed record VariantGap
{
    /// <summary>The other variant's language id.</summary>
    public required string LanguageId { get; init; }

    /// <summary>Of the encodings tried, how many it decodes and the language does not.</summary>
    public required int Encodings { get; init; }

    /// <summary>The mnemonics it decodes any of them to that the language decodes none of the encodings tried to.</summary>
    public required IReadOnlyList<string> Mnemonics { get; init; }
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

    /// <summary>
    /// Whether the block is marked as changing without the program writing it, by a memory plan's
    /// <see cref="MemoryRange.Volatile"/> or by other means. Always <c>false</c> from a server before wire revision 2.
    /// </summary>
    public bool Volatile { get; init; }
}

/// <summary>A program in a project on disk, as <see cref="GhidraClient.ListProjectProgramsAsync"/> lists it.</summary>
public sealed record ProjectProgram
{
    /// <summary>The program's name in the project, which a program in another folder may share.</summary>
    public required string Name { get; init; }

    /// <summary>
    /// Its path in the project, e.g. <c>"/target"</c> or <c>"/firmware/target"</c>, which
    /// <see cref="GhidraClient.OpenProgramAsync"/> takes as its <c>programPath</c>.
    /// </summary>
    public required string Path { get; init; }

    /// <summary>The language it was imported with, e.g. <c>"x86:LE:32:default"</c>; empty when the project does not say.</summary>
    public required string LanguageId { get; init; }

    /// <summary>The SHA-256 of the file it was imported from, as hex; empty when the project does not say.</summary>
    public required string Sha256 { get; init; }
}
