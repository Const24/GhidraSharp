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
    /// bytes at any of the places, most first. A lead that the refusal there comes from the context and not from the
    /// instruction set, and no more: data decodes under another mode too.
    /// </summary>
    public IReadOnlyList<ContextDecodes> DecodedUnderContext { get; init; } = [];

    /// <summary>
    /// How many of the places the settings of <see cref="DecodedUnderContext"/> were tried at: the lowest of those not
    /// counted in <see cref="UndecodableFillTargets"/>, at most 1024; 0 where the language has no context register.
    /// </summary>
    public int ContextTriedTargets { get; init; }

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

    /// <summary>
    /// Instructions the listing holds in no function's body, a routine nothing calls at a known address among them, and
    /// data something decoded as code. Counted for the whole program alone; <c>null</c> where the call named addresses.
    /// </summary>
    public int? InstructionsOutsideFunctions { get; init; }

    /// <summary>
    /// How many runs <see cref="InstructionsOutsideFunctions"/> make, one after another with nothing between them;
    /// <c>null</c> where the call named addresses.
    /// </summary>
    public int? RunsOutsideFunctions { get; init; }

    /// <summary>
    /// The starts of the longest of <see cref="RunsOutsideFunctions"/> by their instructions, at most 10, longest first;
    /// <c>null</c> where the call named addresses.
    /// </summary>
    public IReadOnlyList<string>? RunsOutsideFunctionsSamples { get; init; }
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

    /// <summary>
    /// For <c>call_into_no_function</c>, the entry of the function whose body holds <see cref="Target"/>, when one
    /// does: the call goes into the middle of that function, and a function defined at the target is carved out of
    /// it. <c>null</c> when no function holds the target, and for the other kinds.
    /// </summary>
    public string? TargetFunctionEntry { get; init; }

    /// <summary>That function's name; <c>null</c> when <see cref="TargetFunctionEntry"/> is.</summary>
    public string? TargetFunctionName { get; init; }
}

/// <summary>A page of <see cref="FlowGapSite"/> rows in address order.</summary>
public sealed record FlowGapSitePage
{
    /// <summary>The rows; every row of one instruction is on one page.</summary>
    public required IReadOnlyList<FlowGapSite> Sites { get; init; }

    /// <summary>Where the next page starts; <c>null</c> when the walk reached the end of its range.</summary>
    public string? NextStart { get; init; }
}

/// <summary>
/// A run of bytes the listing holds as nothing that reads as instructions from its start to one that ends a flow, as
/// <see cref="GhidraClient.FindUndefinedCodeAsync"/> finds it. A lead: data reads as instructions too.
/// </summary>
public sealed record UndefinedCodeRun
{
    /// <summary>Where the run starts, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>Its bytes, to the end of the instruction that ends it or of that instruction's delay slots.</summary>
    public required ulong Length { get; init; }

    /// <summary>How many instructions it holds, the one that ends it and its delay slots counted.</summary>
    public required int Instructions { get; init; }

    /// <summary>How it ends: <c>return</c>, <c>jump</c>, <c>computed_jump</c>, or <c>call</c> for a call that does not return.</summary>
    public required string EndsWith { get; init; }
}

/// <summary>A page of <see cref="UndefinedCodeRun"/> rows in address order.</summary>
public sealed record UndefinedCodePage
{
    /// <summary>The lowest runs of the range.</summary>
    public required IReadOnlyList<UndefinedCodeRun> Runs { get; init; }

    /// <summary>
    /// Where the next page starts: the first run not in <see cref="Runs"/>, or <see cref="StoppedAt"/> when the sweep
    /// met none past them. <c>null</c> when <see cref="Runs"/> holds every run of the range.
    /// </summary>
    public string? NextStart { get; init; }

    /// <summary>
    /// How many runs the sweep found from its start to <see cref="StoppedAt"/>, or to the end of the range when
    /// <see cref="Complete"/>; the ones in <see cref="Runs"/> are among them.
    /// </summary>
    public required int Total { get; init; }

    /// <summary>
    /// False when the sweep stopped short of the end of its range: at the first run past a full page when not counting
    /// every run, or having read as many instructions as one call reads, a page full or not.
    /// </summary>
    public required bool Complete { get; init; }

    /// <summary>
    /// Where a sweep that is not <see cref="Complete"/> stopped: no run at or above it is in <see cref="Total"/>.
    /// Counting every run, it lies past <see cref="NextStart"/> when the sweep met a run past the page, and a count
    /// goes on from here while the pages go on from <see cref="NextStart"/>. <c>null</c> when the sweep is complete.
    /// </summary>
    public string? StoppedAt { get; init; }
}

/// <summary>What the instructions of a range are, by count, as <see cref="GhidraClient.GetInstructionCensusAsync"/> answers.</summary>
public sealed record InstructionCensus
{
    /// <summary>The language the bytes were read under.</summary>
    public required string LanguageId { get; init; }

    /// <summary>
    /// What was walked: <c>listing</c>, the instructions the listing holds, or <c>bytes</c>, every initialized
    /// executable byte the listing does not hold as data, read as instructions from the start of each run of them.
    /// </summary>
    public required string Walk { get; init; }

    /// <summary>
    /// For a listing walk, the alignment the program's instructions keep, as <see cref="FlowGaps.InstructionAlignment"/>
    /// has it; for a walk of bytes, how far the walk steps past a place that reads as nothing.
    /// </summary>
    public required int Alignment { get; init; }

    /// <summary>The instructions counted.</summary>
    public required long Instructions { get; init; }

    /// <summary>Their bytes.</summary>
    public required long InstructionBytes { get; init; }

    /// <summary>In a walk of bytes, the bytes at places that read as no instruction.</summary>
    public required long UndecodableBytes { get; init; }

    /// <summary>In a walk of bytes, the bytes of fill, one value repeated over 16 bytes or more, which are not read.</summary>
    public required long FillBytes { get; init; }

    /// <summary>In a walk of bytes, the bytes the listing holds as data, which are not read.</summary>
    public required long DataBytes { get; init; }

    /// <summary>In a listing walk, the instructions that start off <see cref="Alignment"/>: counted here and in nothing else.</summary>
    public required long MisalignedInstructions { get; init; }

    /// <summary>How many mnemonics the instructions have; <see cref="Mnemonics"/> holds the most frequent.</summary>
    public required int MnemonicsTotal { get; init; }

    /// <summary>Instructions by mnemonic, most first; one in a delay slot counts under the name it has outside one.</summary>
    public required IReadOnlyList<MnemonicCount> Mnemonics { get; init; }

    /// <summary>Under a language that is not the program's: the instructions it reads where the program's language reads none.</summary>
    public required long VariantOnlyInstructions { get; init; }

    /// <summary>How many mnemonics those have.</summary>
    public required int VariantOnlyMnemonics { get; init; }

    /// <summary>Those instructions by mnemonic, most first, each with its lowest addresses.</summary>
    public required IReadOnlyList<MnemonicCount> VariantOnly { get; init; }

    /// <summary>Reads from an address the instruction fixes, as a load relative to the program counter is.</summary>
    public required long Loads { get; init; }

    /// <summary>Of <see cref="Loads"/>, the ones that read where the program has no bytes, or more than 8: they are in no range.</summary>
    public required long LoadsWithoutValue { get; init; }

    /// <summary>How many ranges the loaded values fall in; <see cref="ValueRanges"/> holds the most loaded.</summary>
    public required int ValueRangesTotal { get; init; }

    /// <summary>The loads by the range their value lies in, most loads first.</summary>
    public required IReadOnlyList<LoadedValueRange> ValueRanges { get; init; }

    /// <summary>
    /// Where the next call goes on: the walk stopped there, having read as many instructions as one call reads.
    /// <c>null</c> when it reached the end of the range.
    /// </summary>
    public string? NextStart { get; init; }
}

/// <summary>A mnemonic and how many instructions have it.</summary>
public sealed record MnemonicCount
{
    /// <summary>The mnemonic, as the language writes it.</summary>
    public required string Mnemonic { get; init; }

    /// <summary>How many instructions have it.</summary>
    public required long Count { get; init; }

    /// <summary>The lowest addresses, at most 5, where the list gives them; empty where it does not.</summary>
    public IReadOnlyList<string> Samples { get; init; } = [];
}

/// <summary>The loads whose values lie in one range.</summary>
public sealed record LoadedValueRange
{
    /// <summary>The lowest value of the range.</summary>
    public required ulong Start { get; init; }

    /// <summary>The highest value of the range, included.</summary>
    public required ulong End { get; init; }

    /// <summary>How many loads read a value in it.</summary>
    public required long Loads { get; init; }

    /// <summary>The lowest of them by instruction, at most 3.</summary>
    public required IReadOnlyList<FixedAddressLoad> Samples { get; init; }
}

/// <summary>One read from an address its instruction fixes.</summary>
public sealed record FixedAddressLoad
{
    /// <summary>The instruction, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>The address it reads, as hex.</summary>
    public required string ReadAddress { get; init; }

    /// <summary>What the program's bytes hold there, in the byte order of the language read under.</summary>
    public required ulong Value { get; init; }

    /// <summary>How many bytes it reads.</summary>
    public required int Size { get; init; }
}
