namespace Const24.GhidraSharp;

// Public, documented result types for the GhidraSharp API — the whole public
// surface. The gRPC wire types (Const24.GhidraSharp.Protocol.*) never leak out
// of GhidraClient. A record carries a Ghidra* prefix only where its bare name
// would collide in a consumer's namespace (Function, Symbol, Instruction, ...).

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
