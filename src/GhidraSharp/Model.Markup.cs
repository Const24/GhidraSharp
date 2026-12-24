namespace Const24.GhidraSharp;

/// <summary>
/// What <see cref="GhidraClient.DefineFunctionAsync"/> did: a function, or why not, with the program left as it was.
/// <c>not_a_function</c> is the exception: Ghidra refused the function after the code was decoded, and that code stays.
/// </summary>
public sealed record DefineFunctionOutcome
{
    /// <summary>
    /// Why no function was made, or <c>null</c> when one was: <c>not_in_memory</c>, <c>no_bytes</c>, <c>unaligned</c>,
    /// <c>already_a_function</c>, <c>defined_data</c>, <c>inside_instruction</c>, <c>undecodable</c>, <c>conflict</c>,
    /// <c>name_refused</c>, <c>not_a_function</c> or <c>other_instruction_set</c>. <c>conflict</c> means the bytes
    /// decode, and the instruction or its delay slot would run over code or data already there;
    /// <c>other_instruction_set</c>, that an odd address named the instruction set other than the one the code
    /// standing there was decoded under.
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

    /// <summary>
    /// Where the function's own flow went on and decoding could not follow it, ascending; empty when its flow ended
    /// in code. The body ends short of each, so without this a function cut short reads like a whole one.
    /// </summary>
    public IReadOnlyList<DecodingStop> DecodingStopped { get; init; } = [];

    /// <summary>
    /// The function's code stands under the instruction set an address's low bit names (ARM's Thumb), whether this
    /// call or an earlier one decoded it. <see cref="Entry"/> is the even address, so only this says how to make the
    /// same function again: by the entry with its low bit set.
    /// </summary>
    public bool InstructionSetBit { get; init; }

    /// <summary>
    /// The functions Ghidra made beside this one, nearest first: where it takes code that only jumps away for a stub, it makes a
    /// function of what the stub jumps to as well where none stands there, and so on along a chain of stubs. Empty for a
    /// function that is no stub, and where every function behind the stub stood before.
    /// </summary>
    public IReadOnlyList<MadeFunction> AlsoMade { get; init; } = [];
}

/// <summary>A function Ghidra made beside the one asked for: what a stub, or a stub behind it, jumps to.</summary>
public sealed record MadeFunction
{
    /// <summary>Where the function starts.</summary>
    public required string Entry { get; init; }

    /// <summary>What it is called.</summary>
    public required string Name { get; init; }

    /// <summary>Its code stands under the instruction set an address's low bit names, as <see cref="DefineFunctionOutcome.InstructionSetBit"/> says of the stub.</summary>
    public bool InstructionSetBit { get; init; }
}

/// <summary>A place a new function's flow reached and no instruction could be decoded at.</summary>
public sealed record DecodingStop
{
    /// <summary>Where the flow went on to: the next instruction's place on a fall-through, or the target of a jump.</summary>
    public required string Address { get; init; }

    /// <summary>Why, as the Error bookmark decoding left says: a word no instruction encodes, data in the way, or memory that does not exist.</summary>
    public required string Reason { get; init; }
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

/// <summary>One address that holds a comment, and what it holds, from <see cref="GhidraClient.ListCommentsAsync"/>.</summary>
public sealed record CommentedAddress
{
    /// <summary>The address, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>Its comments; a type with none there is empty.</summary>
    public required GhidraComments Comments { get; init; }
}

/// <summary>One page of the commented addresses of a program or a range, in address order.</summary>
public sealed record CommentPage
{
    /// <summary>The addresses, at most the limit asked for.</summary>
    public required IReadOnlyList<CommentedAddress> Addresses { get; init; }

    /// <summary>The first commented address this page did not hold, to pass as <c>start</c>, or <c>null</c>.</summary>
    public string? NextStart { get; init; }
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

/// <summary>What a run of <see cref="GhidraClient.AnalyzeAsync"/> came to, counted before and after it.</summary>
public sealed record AnalysisRun
{
    /// <summary>One row per analyzer the call switched, read back after the run, as an import reports them.</summary>
    public required IReadOnlyList<AnalyzerOutcome> Analyzers { get; init; }

    /// <summary>The functions the program defined before the run, as <see cref="GhidraClient.ListFunctionsAsync"/> lists them.</summary>
    public required int FunctionsBefore { get; init; }

    /// <summary>The functions it defines after the run.</summary>
    public required int FunctionsAfter { get; init; }

    /// <summary>The instructions the listing held before the run.</summary>
    public required long InstructionsBefore { get; init; }

    /// <summary>The instructions it holds after the run.</summary>
    public required long InstructionsAfter { get; init; }

    /// <summary>How long the run took in the server.</summary>
    public required TimeSpan Elapsed { get; init; }
}

/// <summary>What <see cref="GhidraClient.DefinePointedFunctionsAsync"/> made of a table of code pointers.</summary>
public sealed record PointedFunctions
{
    /// <summary>One row for each pointer, in the order they stand, each of kind <c>pointer</c>.</summary>
    public required IReadOnlyList<SeedOutcome> Pointers { get; init; }

    /// <summary>Code was decoded or a function made: the program is not what it was.</summary>
    public bool Changed { get; init; }
}
