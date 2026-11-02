namespace Const24.GhidraSharp;

// Public, documented result types for the GhidraSharp API — the whole public
// surface. The gRPC wire types (Const24.GhidraSharp.Protocol.*) never leak out
// of GhidraClient. A record carries a Ghidra* prefix only where its bare name
// would collide in a consumer's namespace (Function, Symbol, Instruction, ...).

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
