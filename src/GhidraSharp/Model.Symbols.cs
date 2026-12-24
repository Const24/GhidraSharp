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
    /// Whether this is a call made by a jump: the instruction at <see cref="FromAddress"/> is a jump by its encoding, and
    /// does not come back, as a tail call does. Where the jump lands on a function's entry analysis typed the reference a
    /// call, and <see cref="IsCall"/> is true for it as for a call that returns; where it goes to a PE's import through
    /// its slot the reference is typed a jump, and <see cref="IsCall"/> is false.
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

    /// <summary>
    /// What Ghidra records as the import's address in its library, or empty. For a PE that is not bound it is what the file
    /// holds in the import's slot, the offset of the entry with its name, and no address: <see cref="SlotAddress"/> is the slot.
    /// </summary>
    public required string ResolvedAddress { get; init; }

    /// <summary>
    /// The address of the slot the program reaches the import through, as a PE's import table gives it one, the lowest where
    /// it has several, or null where it has none. <see cref="GhidraClient.GetReferencesToAsync"/> on it gives the instructions
    /// that read it, and not the calls through a stub.
    /// </summary>
    public string? SlotAddress { get; init; }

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
