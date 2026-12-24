namespace Const24.GhidraSharp;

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

    /// <summary>
    /// False when there is no defined data at the requested address: undefined bytes come back as a one-byte item of
    /// type <c>undefined</c> with this false. Always false from <see cref="GhidraClient.ReadDataAsAsync"/>, whose item
    /// is a reading and not in the program.
    /// </summary>
    public required bool Defined { get; init; }
}

/// <summary>One page of the data items over an address range, from <see cref="GhidraClient.ListDataItemsAsync"/>.</summary>
public sealed record DataItemPage
{
    /// <summary>The items, in address order.</summary>
    public required IReadOnlyList<DataItem> Items { get; init; }

    /// <summary>
    /// Where the first item this page did not hold starts, to pass as <c>start</c>, or <c>null</c> when none is left. A
    /// reading that stops short of the range's end names the place it could not read, and a call from there says why.
    /// </summary>
    public string? NextStart { get; init; }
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

/// <summary>What <see cref="GhidraClient.ApplyDataTypeAsync"/> would take at an address, with nothing written.</summary>
public sealed record DataTypePreview
{
    /// <summary>The defined data it would take, in the form of <see cref="AppliedDataType.Replaced"/>.</summary>
    public string? Replaced { get; init; }

    /// <summary>What its bytes hold: <c>instruction</c>, <c>data</c> or <c>none</c>.</summary>
    public required string Displaced { get; init; }

    /// <summary>The lowest instruction it would clear, which can start past the address asked about.</summary>
    public string? FirstInstruction { get; init; }

    /// <summary>
    /// Each defined item it would take, in address order: every one, where <see cref="Replaced"/> names the first few and
    /// counts the rest.
    /// </summary>
    public required IReadOnlyList<TakenData> Taken { get; init; }
}

/// <summary>A defined item as it stands, which a type laid over it would take, or which holds one back.</summary>
public sealed record TakenData
{
    /// <summary>Where it starts, as hex.</summary>
    public required string Address { get; init; }

    /// <summary>Its type's name, as <see cref="AppliedDataType.Replaced"/> gives it.</summary>
    public required string DataType { get; init; }

    /// <summary>The bytes it takes now, fewer than its type's where what stands behind it cuts it short.</summary>
    public required int Length { get; init; }

    /// <summary>
    /// The paths of the structs, unions, enums and typedefs it is made of by value: its own type among them, and what that
    /// reaches through typedefs, arrays and members. What a pointer points to is not here. Empty for a built-in type.
    /// </summary>
    public required IReadOnlyList<string> MadeOf { get; init; }
}

/// <summary>One field of a struct stated for <see cref="GhidraClient.DefineStructAsync(string, IReadOnlyList{StructField}, int, bool, bool, CancellationToken)"/>.</summary>
/// <param name="Offset">Where it starts, in bytes from the struct's start.</param>
/// <param name="Type">
/// Its type, spelled as for <see cref="GhidraClient.ApplyDataTypeAsync"/>: a built-in, a named type, a pointer
/// <c>int *</c>, an array <c>char[16]</c>.
/// </param>
/// <param name="Name">Its name; <c>null</c> takes Ghidra's default for a field at that offset.</param>
public sealed record StructField(int Offset, string Type, string? Name = null);

/// <summary>
/// What <see cref="GhidraClient.DefineStructAsync(string, IReadOnlyList{StructField}, int, bool, bool, CancellationToken)"/>
/// or <see cref="GhidraClient.DefineTypesFromSourceAsync"/> did: the types as they now stand, or why nothing was written.
/// </summary>
public sealed record DefineStructOutcome
{
    /// <summary>
    /// Why nothing was written, or <c>null</c> when every type stands as stated: <c>name_refused</c>,
    /// <c>unknown_type</c>, <c>unsized_type</c>, <c>bad_size</c>, <c>bad_offset</c>, <c>bad_field</c>,
    /// <c>fields_overlap</c>, <c>past_size</c>, <c>empty</c>, <c>parse_failed</c>, <c>nothing_defined</c>,
    /// <c>holder_not_stated</c> or <c>differs</c>. The last means a type of that name stands with another layout and
    /// replacing was not asked for, and <see cref="Reason"/> names what differs; <c>holder_not_stated</c>, that the replace,
    /// or the completion of C's incomplete type, changes the length of a type a struct or union holds by value, or the
    /// alignment of one a packed struct or union holds, and the call does not state that holder beside it: Ghidra would lay
    /// the holder out again by itself, in a layout no definition states.
    /// </summary>
    public string? Refusal { get; init; }

    /// <summary>The refusal in words, for a reader.</summary>
    public string? Reason { get; init; }

    /// <summary>One row for each type the definition names; empty after a refusal other than <c>differs</c>.</summary>
    public required IReadOnlyList<DefinedType> Types { get; init; }

    /// <summary>A type was made, completed or replaced: the program is not what it was.</summary>
    public bool Changed { get; init; }
}

/// <summary>One type a definition names, and what the call did with it or, when it wrote nothing, would do.</summary>
public sealed record DefinedType
{
    /// <summary>The type's name.</summary>
    public required string Name { get; init; }

    /// <summary>Its category path and name, as <see cref="GhidraDataType.Path"/> gives it.</summary>
    public required string Path { get; init; }

    /// <summary>Its kind, as <see cref="GhidraDataType.Kind"/>: <c>Structure</c>, <c>Union</c>, <c>Enum</c> or <c>TypeDef</c>.</summary>
    public required string Kind { get; init; }

    /// <summary>Its length in bytes.</summary>
    public required int Size { get; init; }

    /// <summary>
    /// <c>created</c>, <c>unchanged</c> (the same layout stood), <c>completed</c> (it stood empty, made by a definition
    /// that named its tag before any definition, as C's incomplete type, and took the stated layout, which takes no
    /// replace unless data is of it), <c>replaced</c>, or <c>differs</c> (another layout stands, and stays).
    /// </summary>
    public required string Outcome { get; init; }

    /// <summary>On <c>replaced</c> and <c>differs</c>: the layout that stood under the name, in words for a reader.</summary>
    public string? Stood { get; init; }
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
