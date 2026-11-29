namespace Const24.GhidraSharp;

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

    /// <summary>
    /// Places code flows on to that hold no instruction because their bytes decode to none under the program's
    /// language and context. The code from each on is missing; a function ends short of one and reads as whole.
    /// </summary>
    public int UndecodableFlowTargets { get; init; }

    /// <summary>The lowest of <see cref="UndecodableFlowTargets"/>, at most 10.</summary>
    public IReadOnlyList<string> UndecodableFlowSamples { get; init; } = [];

    /// <summary>
    /// Each other language of the processor, byte order and address size that decodes the bytes at any of them, under
    /// its default context, most first; a language the call named has a row whatever it decodes. A place counted in
    /// <see cref="UndecodableFillTargets"/> is credited to none.
    /// </summary>
    public IReadOnlyList<VariantDecodes> DecodedByVariants { get; init; } = [];

    /// <summary>
    /// Of <see cref="UndecodableFlowTargets"/>, the places whose 16 bytes are one value repeated: fill, which a wider
    /// language decodes as readily as code, so it is a witness for no language and no context.
    /// </summary>
    public int UndecodableFillTargets { get; init; }

    /// <summary>
    /// The program's own language with one field of its context register set to another value, where that decodes the
    /// bytes at any of the places: the refusal there comes from the context, not from the instruction set. Most first.
    /// </summary>
    public IReadOnlyList<ContextDecodes> DecodedUnderContext { get; init; } = [];

    /// <summary>Places code flows on to that lie inside an instruction, not at its start: one of the two readings is wrong.</summary>
    public int FlowsIntoInstructions { get; init; }

    /// <summary>The lowest of <see cref="FlowsIntoInstructions"/>, at most 10.</summary>
    public IReadOnlyList<string> FlowsIntoInstructionSamples { get; init; } = [];

    /// <summary>Instructions that start off <see cref="InstructionAlignment"/>, where most of the program's instructions do not.</summary>
    public int MisalignedInstructions { get; init; }

    /// <summary>The lowest of <see cref="MisalignedInstructions"/>, at most 10.</summary>
    public IReadOnlyList<string> MisalignedInstructionSamples { get; init; } = [];

    /// <summary>
    /// The greatest power of two, at most 16, that divides the length of every instruction of the program, whatever
    /// alignment its language declares; 1 leaves nothing to count as misaligned.
    /// </summary>
    public int InstructionAlignment { get; init; }

    /// <summary>Calls whose target is known and no function starts there, which no call edge shows.</summary>
    public int CallsIntoNoFunction { get; init; }

    /// <summary>The lowest call sites of <see cref="CallsIntoNoFunction"/>, at most 10.</summary>
    public IReadOnlyList<string> CallsIntoNoFunctionSamples { get; init; } = [];

    /// <summary>The lowest instructions of <see cref="UnresolvedComputedJumps"/>, at most 10.</summary>
    public IReadOnlyList<string> UnresolvedComputedJumpSamples { get; init; } = [];

    /// <summary>The lowest instructions of <see cref="UnresolvedCallSites"/>, at most 10.</summary>
    public IReadOnlyList<string> UnresolvedCallSiteSamples { get; init; } = [];
}

/// <summary>How many of the places flow could not decode a language decodes, under its default context.</summary>
public sealed record VariantDecodes
{
    /// <summary>The language's id.</summary>
    public required string LanguageId { get; init; }

    /// <summary>How many of the places it decodes the bytes at.</summary>
    public required int FlowTargets { get; init; }
}

/// <summary>How many of the places flow could not decode the program's own language decodes with one context field changed.</summary>
public sealed record ContextDecodes
{
    /// <summary>A field of the language's context register, as the language names it: <c>TMode</c> on ARM.</summary>
    public required string Field { get; init; }

    /// <summary>The value the field was set to.</summary>
    public required ulong Value { get; init; }

    /// <summary>How many of the places decode with it.</summary>
    public required int FlowTargets { get; init; }
}

/// <summary>One gap in the flow records at one instruction, as <see cref="GhidraClient.ListFlowGapSitesAsync"/> lists it.</summary>
public sealed record FlowGapSite
{
    /// <summary>
    /// <c>unresolved_computed_jump</c>, <c>unresolved_call_site</c>, <c>undecodable_flow_target</c>,
    /// <c>call_into_no_function</c>, <c>flow_into_instruction</c> or <c>misaligned_instruction</c>.
    /// </summary>
    public required string Kind { get; init; }

    /// <summary>The instruction, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>The entry of the function holding the instruction; <c>null</c> when none does.</summary>
    public string? FunctionEntry { get; init; }

    /// <summary>That function's name; <c>null</c> when none holds the instruction.</summary>
    public string? FunctionName { get; init; }

    /// <summary>
    /// Where the instruction's flow goes: the place that does not decode, the address inside an instruction, or the
    /// called address no function starts at. <c>null</c> for the other kinds.
    /// </summary>
    public string? Target { get; init; }
}

/// <summary>A page of <see cref="FlowGapSite"/> rows in address order.</summary>
public sealed record FlowGapSitePage
{
    /// <summary>The rows; every row of one instruction is on one page.</summary>
    public required IReadOnlyList<FlowGapSite> Sites { get; init; }

    /// <summary>Where the next page starts; <c>null</c> when the walk reached the end of its range.</summary>
    public string? NextStart { get; init; }
}
