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
