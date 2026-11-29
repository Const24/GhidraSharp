namespace Const24.GhidraSharp;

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

    /// <summary>Whether this reference is a call (any flavor of call <c>RefType</c>).</summary>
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

    /// <summary>
    /// Whether this is a call made by a jump: the instruction at <see cref="FromAddress"/> is a jump by its encoding,
    /// and analysis typed the reference a call because the jump lands on a function's entry and does not come back, as
    /// a tail call does. <see cref="IsCall"/> is true for it as for a call that returns.
    /// </summary>
    public bool IsTailCall { get; init; }
}

/// <summary>Which end of a reference an address range holds, for <see cref="GhidraClient.ListReferencesAsync"/>.</summary>
public enum ReferenceDirection
{
    /// <summary>The range holds the references' targets: who refers into it.</summary>
    To,

    /// <summary>The range holds the references' sources: what the code and data in it refer to.</summary>
    From,
}

/// <summary>One page of the references over an address range, from <see cref="GhidraClient.ListReferencesAsync"/>.</summary>
public sealed record ReferencePage
{
    /// <summary>The references, ordered by the end the range holds, at most the limit asked for.</summary>
    public required IReadOnlyList<GhidraReference> References { get; init; }

    /// <summary>The address of the first reference this page did not hold, to pass as <c>start</c>, or <c>null</c>.</summary>
    public string? NextStart { get; init; }

    /// <summary>
    /// How many of <see cref="NextStart"/>'s references came before the next page, to pass as <c>skip</c>: a page can
    /// end inside one address's references. 0 when it ended between addresses or nothing is left.
    /// </summary>
    public int NextSkip { get; init; }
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

    /// <summary>The charset its bytes are read in, as Ghidra names it: <c>US-ASCII</c>, <c>UTF-16</c>. Empty from an older server.</summary>
    public string Charset { get; init; } = "";

    /// <summary>The bytes the defined string takes in memory, with any terminator. 0 from an older server.</summary>
    public int Length { get; init; }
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

    /// <summary>
    /// The defined strings the search read, matching or not; 0 says Ghidra defined none, so nothing could match.
    /// A truncated search counts only the strings up to the match past the limit.
    /// </summary>
    public long SearchedStrings { get; init; }

    /// <summary>
    /// The blocks <see cref="GhidraClient.FindBytesAsync"/> walks (initialized, loaded, unmapped) that hold no defined
    /// string, where text can still sit as bytes. A block left out can hold such text too, beside the strings it does hold.
    /// Empty when <see cref="Truncated"/>, because the search stopped before it read every block.
    /// </summary>
    public IReadOnlyList<MemoryBlockExtent> BlocksWithoutStrings { get; init; } = [];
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

    /// <summary>What memory holds where the pattern matched, one byte per pattern byte: the value of each wildcard.</summary>
    public required byte[] Bytes { get; init; }

    /// <summary>
    /// How many match starts this one stands for, itself included: 1 unless the search was asked for runs, where starts
    /// that follow one another, each one alignment after the last, are one match.
    /// </summary>
    public long RunCount { get; init; } = 1;

    /// <summary>Where the last of those starts: <see cref="Address"/> for a match that stands for itself alone.</summary>
    public required string RunLast { get; init; }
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

/// <summary>One place a value search matched, from <see cref="GhidraClient.FindValuesAsync"/>.</summary>
public sealed record FoundValue
{
    /// <summary>Where the value starts.</summary>
    public required string Address { get; init; }

    /// <summary>The value, read unsigned in the program's byte order.</summary>
    public required ulong Value { get; init; }

    /// <summary>The memory block holding its first byte.</summary>
    public required string Block { get; init; }

    /// <summary>The function whose body holds it, or <c>null</c> if none does.</summary>
    public string? FunctionName { get; init; }

    /// <summary>That function's entry, or <c>null</c>.</summary>
    public string? FunctionEntry { get; init; }

    /// <summary>
    /// What the listing holds on its first byte, as <see cref="AddressDescription.CodeUnit"/> names it:
    /// <c>"instruction"</c>, <c>"data"</c> for defined data, or <c>"undefined"</c> for bytes no analysis decoded.
    /// </summary>
    public required string CodeUnit { get; init; }

    /// <summary>Where that instruction or data item starts, below <see cref="Address"/> when the value is inside it.</summary>
    public string? CodeUnitStart { get; init; }

    /// <summary>
    /// How many matches this one stands for, itself included: 1 unless the search was asked for runs, where matches that
    /// follow one another, each one alignment after the last, are one match. Everything else here is the first one's.
    /// </summary>
    public long RunCount { get; init; } = 1;

    /// <summary>Where the last of those starts: <see cref="Address"/> for a match that stands for itself alone.</summary>
    public required string RunLast { get; init; }

    /// <summary>
    /// What refers to the match: the references to the data item or the undefined byte holding it, and to its own
    /// address when it lies inside that item. A literal pool lies in no function's body, so this is where the code
    /// that loads a pool word is named; before analysis nothing refers to one. Empty for a match inside an
    /// instruction, where a reference is a jump or a call to the instruction. At most 32 of them:
    /// <see cref="ReferrerCount"/> is how many there are.
    /// </summary>
    public IReadOnlyList<ValueReferrer> Referrers { get; init; } = [];

    /// <summary>How many references there are, which can be more than <see cref="Referrers"/> lists.</summary>
    public int ReferrerCount { get; init; }
}

/// <summary>A place that refers to what holds a value <see cref="GhidraClient.FindValuesAsync"/> found.</summary>
public sealed record ValueReferrer
{
    /// <summary>The referring address.</summary>
    public required string FromAddress { get; init; }

    /// <summary>Ghidra's name for the reference's type, such as <c>READ</c> or <c>DATA</c>.</summary>
    public required string ReferenceType { get; init; }

    /// <summary>The function whose body holds <see cref="FromAddress"/>, or <c>null</c> if none does.</summary>
    public string? FunctionName { get; init; }

    /// <summary>That function's entry, or <c>null</c>.</summary>
    public string? FunctionEntry { get; init; }
}

/// <summary>What a value search found and what it covered, as <see cref="ByteSearchResult"/> says it.</summary>
public sealed record ValueSearchResult
{
    /// <summary>The matches, in address order.</summary>
    public required IReadOnlyList<FoundValue> Matches { get; init; }

    /// <summary>The first match not returned, to pass as <c>start</c>, or <c>null</c> when none is left.</summary>
    public string? NextStart { get; init; }

    /// <summary>The blocks the search reached.</summary>
    public required IReadOnlyList<MemoryBlockExtent> SearchedBlocks { get; init; }

    /// <summary>How many addresses a match could start at that it looked at, aligned or not.</summary>
    public required ulong SearchedBytes { get; init; }

    /// <summary>Blocks in bounds with no bytes to read.</summary>
    public required IReadOnlyList<MemoryBlockExtent> SkippedUninitialized { get; init; }

    /// <summary>Blocks in bounds that hold bytes outside the running program's address space.</summary>
    public required IReadOnlyList<MemoryBlockExtent> SkippedNotLoaded { get; init; }

    /// <summary>Blocks in bounds that are views of bytes another block holds, which would otherwise count twice.</summary>
    public required IReadOnlyList<MemoryBlockExtent> SkippedMapped { get; init; }
}

/// <summary>
/// A program's resources, read from a PE image's resource directory in program memory. Any other format has
/// none: <see cref="IsPortableExecutable"/> is false and <see cref="ExecutableFormat"/> names the format.
/// </summary>
public sealed record ProgramResources
{
    /// <summary>The program's executable format as its loader names it, e.g. <c>"Portable Executable (PE)"</c>.</summary>
    public required string ExecutableFormat { get; init; }

    /// <summary>Whether the program is a PE image, the one format whose resources are read.</summary>
    public required bool IsPortableExecutable { get; init; }

    /// <summary>Where the resource directory starts, as hex; <c>null</c> when the image has none.</summary>
    public string? DirectoryAddress { get; init; }

    /// <summary>The resources that matched, in directory order: by type, then id, then language.</summary>
    public required IReadOnlyList<PeResource> Resources { get; init; }
}

/// <summary>
/// One resource in one language. A string table's strings and a version resource's fields are decoded; any other
/// type is named by where its data sits, for <see cref="GhidraClient.ReadBytesAsync"/>.
/// </summary>
public sealed record PeResource
{
    /// <summary>The type's number, e.g. 6 for a string table; 0 for a type with a name of its own.</summary>
    public required int TypeId { get; init; }

    /// <summary>The type's predefined name, e.g. <c>"RT_STRING"</c>, or the name it was given; empty for an unknown number.</summary>
    public required string TypeName { get; init; }

    /// <summary>The resource's number; 0 for one with a name. A string table's number is its block, from 1.</summary>
    public required int Id { get; init; }

    /// <summary>The resource's name, or <c>null</c> for a numbered one.</summary>
    public string? Name { get; init; }

    /// <summary>The language id, e.g. 1033; 0 is the neutral language.</summary>
    public required int Language { get; init; }

    /// <summary>Where the data starts, as hex; <c>null</c> when its data entry could not be read.</summary>
    public string? Address { get; init; }

    /// <summary>The data's size in bytes, as the data entry gives it.</summary>
    public required uint Size { get; init; }

    /// <summary>The code page the data entry names; usually 0.</summary>
    public required int CodePage { get; init; }

    /// <summary>
    /// Why the resource could not be read in full, or <c>null</c> when it was. What was read before the damage
    /// stays in <see cref="Strings"/>.
    /// </summary>
    public string? Error { get; init; }

    /// <summary>A string table block's strings, each with the id a program loads it by; empty for any other type.</summary>
    public required IReadOnlyList<ResourceString> Strings { get; init; }

    /// <summary>A version resource's fields, or <c>null</c> for any other type or one that could not be read.</summary>
    public VersionResource? Version { get; init; }
}

/// <summary>A string in a string table block. Block <c>n</c> holds the strings <c>(n - 1) * 16</c> to <c>n * 16 - 1</c>.</summary>
public sealed record ResourceString
{
    /// <summary>The id a program loads the string by.</summary>
    public required int Id { get; init; }

    /// <summary>The string's text.</summary>
    public required string Text { get; init; }

    /// <summary>The address of its length, which the text follows, as hex.</summary>
    public required string Address { get; init; }
}

/// <summary>A version resource: its fixed binary part, and the strings and translations after it.</summary>
public sealed record VersionResource
{
    /// <summary>The fixed part, or <c>null</c> when the resource has none.</summary>
    public FixedFileInfo? Fixed { get; init; }

    /// <summary>Every string of every string table, in the order written.</summary>
    public required IReadOnlyList<VersionString> Strings { get; init; }

    /// <summary>The language and code page pairs the file says it is translated into, each as 8 hex digits, e.g. <c>"040904B0"</c>.</summary>
    public required IReadOnlyList<string> Translations { get; init; }
}

/// <summary>A version resource's fixed binary part.</summary>
public sealed record FixedFileInfo
{
    /// <summary>The file's version, as four numbers, e.g. <c>"1.2.3.4"</c>.</summary>
    public required string FileVersion { get; init; }

    /// <summary>The version of the product the file ships with, as four numbers.</summary>
    public required string ProductVersion { get; init; }

    /// <summary>Which bits of <see cref="FileFlags"/> are meant.</summary>
    public required uint FileFlagsMask { get; init; }

    /// <summary>The flags as written: only the bits <see cref="FileFlagsMask"/> names are meant.</summary>
    public required uint FileFlags { get; init; }

    /// <summary>The operating system the file was built for.</summary>
    public required uint FileOs { get; init; }

    /// <summary>The file's type, e.g. 1 for an application and 2 for a library.</summary>
    public required uint FileType { get; init; }

    /// <summary>The file's subtype, which means something only for a driver or a font.</summary>
    public required uint FileSubtype { get; init; }

    /// <summary>The file's date, as its two halves written together; usually 0.</summary>
    public required ulong FileDate { get; init; }
}

/// <summary>A key and value from one of a version resource's string tables.</summary>
public sealed record VersionString
{
    /// <summary>The table's language and code page, as 8 hex digits, e.g. <c>"040904B0"</c>.</summary>
    public required string Table { get; init; }

    /// <summary>The key, e.g. <c>"FileDescription"</c>.</summary>
    public required string Key { get; init; }

    /// <summary>The value; empty when the key is written with none.</summary>
    public required string Value { get; init; }
}
