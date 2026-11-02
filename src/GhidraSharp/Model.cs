namespace Const24.GhidraSharp;

// Public, documented result types for the GhidraSharp API — the whole public
// surface. The gRPC wire types (Const24.GhidraSharp.Protocol.*) never leak out
// of GhidraClient. A record carries a Ghidra* prefix only where its bare name
// would collide in a consumer's namespace (Function, Symbol, Instruction, ...).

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
