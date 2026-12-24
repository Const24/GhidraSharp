using Const24.GhidraSharp.Protocol;

namespace Const24.GhidraSharp;

public sealed partial class GhidraClient
{
    /// <summary>The defined data item at <paramref name="address"/> (hex). Check <see cref="DataItem.Defined"/> for "nothing there".</summary>
    /// <param name="address">The address to read.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<DataItem> GetDataAtAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetDataAtAsync(new DataAtRequest { Address = address }, cancellationToken: ct);
        return ToDataItem(reply, "GetDataAt");
    }

    /// <summary>
    /// The bytes at <paramref name="address"/> read as <paramref name="dataType"/>, with nothing written to the
    /// program: its value and pointer target as a defined item of that type would give them, whatever the program
    /// holds there. <see cref="DataItem.Defined"/> is false; <see cref="GetDataAtAsync"/> says what the program holds.
    /// </summary>
    /// <param name="address">The address to read (hex).</param>
    /// <param name="dataType">A type name or path, as <see cref="ApplyDataTypeAsync"/> takes it: <c>dword</c>,
    /// <c>char[16]</c>, <c>int *</c>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, the address is invalid, no type has that name, or
    /// the type's bytes run past the memory there or are not all initialized.</exception>
    /// <exception cref="GhidraServerTooOldException">The server, older than this client, answered with what the
    /// program holds there instead of the reading.</exception>
    public async Task<DataItem> ReadDataAsAsync(string address, string dataType, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataType);
        var reply = await _client.GetDataAtAsync(new DataAtRequest { Address = address, DataType = dataType }, cancellationToken: ct);
        var item = ToDataItem(reply, "GetDataAt");
        // A server older than the field ignores it and answers with the program's item, which would pass for the
        // reading. A reading is never defined and always has a type, and every such answer misses one of the two.
        if (item.Defined || item.DataType.Length == 0)
        {
            throw new GhidraServerTooOldException(
                $"GetDataAt answered with what the program holds at {item.Address} and not the bytes read as {dataType}: "
                + $"the server predates reading as a type: {GhidraServerTooOldException.Remedy}.");
        }
        return item;
    }

    private static DataItem ToDataItem(DataReply reply, string operation)
    {
        if (!reply.Success || reply.Data is null)
        {
            throw new GhidraException($"{operation} failed: {reply.Error}");
        }
        return ToDataItem(reply.Data);
    }

    private static DataItem ToDataItem(Protocol.DataItem d) => new()
    {
        Address = d.Address,
        DataType = d.DataType,
        Length = d.Length,
        Value = d.Value,
        IsPointer = d.IsPointer,
        PointerTarget = d.PointerTarget,
        Defined = d.Defined,
    };

    /// <summary>
    /// The data items over an address range, in address order. With no <paramref name="dataType"/>, each item the
    /// program defines that starts in the range; with one, the bytes from <paramref name="start"/> read as consecutive
    /// items of that type, each wholly inside the range, with nothing written, as <see cref="ReadDataAsAsync"/> reads
    /// one: a table of pointers, read as <c>pointer</c>, gives each slot's <see cref="DataItem.PointerTarget"/>.
    /// </summary>
    /// <param name="start">The first address of the range (hex).</param>
    /// <param name="end">The last address an item may hold (hex), in the same address space.</param>
    /// <param name="dataType">A type name or path to read the bytes as; <c>null</c> lists what the program defines.</param>
    /// <param name="limit">Items per page; 0 or less takes the server's default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, an address is invalid, the range runs backwards or across
    /// address spaces, or the first item cannot be read as <paramref name="dataType"/>.</exception>
    /// <returns>One page, with where the next starts.</returns>
    public async Task<DataItemPage> ListDataItemsAsync(
        string start, string end, string? dataType = null, int limit = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(start);
        ArgumentException.ThrowIfNullOrWhiteSpace(end);
        var reply = await _client.ListDataItemsAsync(
            new ListDataItemsRequest { Start = start, End = end, DataType = dataType ?? "", Limit = limit },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListDataItems failed: {reply.Error}");
        }
        return new DataItemPage
        {
            Items = [.. reply.Items.Select(ToDataItem)],
            NextStart = reply.NextStart.Length == 0 ? null : reply.NextStart,
        };
    }

    /// <summary>List data types known to the program (structs, enums, typedefs, …), optionally filtered by name.</summary>
    /// <param name="nameContains">Case-insensitive name filter; null/empty returns all.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<IReadOnlyList<GhidraDataType>> ListDataTypesAsync(string? nameContains = null, CancellationToken ct = default)
    {
        var reply = await _client.ListDataTypesAsync(
            new DataTypesRequest { NameContains = nameContains ?? "" }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListDataTypes failed: {reply.Error}");
        }
        return [.. reply.DataTypes.Select(d => new GhidraDataType
        {
            Name = d.Name,
            DisplayName = d.DisplayName,
            Path = d.Path,
            Kind = d.Kind,
            Length = d.Length,
        })];
    }

    /// <summary>
    /// Get the full member layout of a named data type — struct/union fields with offsets, or enum
    /// constants. <see cref="ListDataTypesAsync"/> gives name/kind/length only; this gives the body.
    /// </summary>
    /// <param name="name">Type name — simple (e.g. <c>"IMAGE_DOS_HEADER"</c>, resolved across all categories) or a full path (e.g. <c>"/winnt.h/IMAGE_DOS_HEADER"</c>).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, the type is unknown, or it is not a struct/union/enum.</exception>
    public async Task<GhidraTypeLayout> GetDataTypeAsync(string name, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        var reply = await _client.GetDataTypeAsync(new GetDataTypeRequest { Name = name }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetDataType failed: {reply.Error}");
        }
        return new GhidraTypeLayout
        {
            Kind = reply.Kind,
            Name = reply.Name,
            TotalLength = reply.TotalLength,
            IsSigned = reply.IsSigned,
            Members = [.. reply.Members.Select(m => new GhidraTypeMember
            {
                Ordinal = m.Ordinal,
                Offset = m.Offset,
                Length = m.Length,
                FieldName = m.FieldName,
                DataType = m.DataType,
                Comment = m.Comment,
                IsBitfield = m.IsBitfield,
            })],
            EnumConstants = [.. reply.EnumConstants.Select(ec => new GhidraEnumConstant
            {
                Name = ec.Name,
                Value = ec.Value,
                Comment = ec.Comment,
            })],
        };
    }

    /// <summary>
    /// Make the struct <paramref name="name"/> in the program's data types, each field where it is stated; the bytes no
    /// field covers stay undefined. The change is made in memory, as <see cref="ApplyDataTypeAsync"/>'s is.
    /// </summary>
    /// <param name="name">The struct's name; it is made in the root category.</param>
    /// <param name="fields">The fields, in any order; none may overlap another.</param>
    /// <param name="size">The struct's length in bytes; 0 is where the last field ends.</param>
    /// <param name="replace">
    /// Give a type of that name that stands with another layout the stated one, so that data already of that type
    /// follows. Unset, such a definition is refused as <c>differs</c>.
    /// </param>
    /// <param name="checkOnly">Answer what the call would do, and write nothing.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The call itself failed. A definition that cannot be made is not an
    /// exception: <see cref="DefineStructOutcome.Refusal"/> says why.</exception>
    /// <returns>The type and what was done with it, or the refusal.</returns>
    public Task<DefineStructOutcome> DefineStructAsync(
        string name, IReadOnlyList<StructField> fields, int size = 0, bool replace = false, bool checkOnly = false,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(fields);
        ArgumentOutOfRangeException.ThrowIfNegative(size);
        var request = new DefineStructRequest { Name = name, Size = (uint)size, Replace = replace, CheckOnly = checkOnly };
        foreach (var field in fields)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(field.Offset);
            request.Fields.Add(new StructFieldSpec { Offset = (uint)field.Offset, Type = field.Type, Name = field.Name ?? "" });
        }
        return DefineStructAsync(request, ct);
    }

    /// <summary>
    /// Make every struct, union, enum and typedef that C declarations declare, read by Ghidra's C parser against the
    /// program's own types and data organization. All of them are made or none is.
    /// </summary>
    /// <param name="cSource">The declarations, e.g. <c>struct Rec { short a; short b; };</c>. No preprocessor runs.</param>
    /// <param name="replace">As on <see cref="DefineStructAsync(string, IReadOnlyList{StructField}, int, bool, bool, CancellationToken)"/>.</param>
    /// <param name="checkOnly">Answer what the call would do, and write nothing.</param>
    /// <param name="keepStanding">
    /// Paths of types the source declares, as <see cref="DefinedType.Path"/> gives them, that keep the layout they stand
    /// with in the program; the source's own is used only where the program has none, and a type declared with one of
    /// them inside is laid out around the standing one. For stating again a source whose type was since replaced.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The call itself failed. Source the parser refuses is not an exception:
    /// <see cref="DefineStructOutcome.Refusal"/> is <c>parse_failed</c>.</exception>
    /// <returns>A row for each type the source declares, or the refusal.</returns>
    public Task<DefineStructOutcome> DefineTypesFromSourceAsync(
        string cSource, bool replace = false, bool checkOnly = false, IReadOnlyCollection<string>? keepStanding = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cSource);
        var request = new DefineStructRequest { CSource = cSource, Replace = replace, CheckOnly = checkOnly };
        request.KeepStanding.AddRange(keepStanding ?? []);
        return DefineStructAsync(request, ct);
    }

    private async Task<DefineStructOutcome> DefineStructAsync(DefineStructRequest request, CancellationToken ct)
    {
        var reply = await _client.DefineStructAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"DefineStruct failed: {reply.Error}");
        }
        return new DefineStructOutcome
        {
            Refusal = NullIfEmpty(reply.Refusal),
            Reason = NullIfEmpty(reply.Reason),
            Changed = reply.Changed,
            Types = [.. reply.DefinedTypes.Select(type => new DefinedType
            {
                Name = type.Name,
                Path = type.Path,
                Kind = type.Kind,
                Size = (int)type.Size,
                Outcome = type.Outcome,
                Stood = NullIfEmpty(type.Stood),
            })],
        };
    }

    /// <summary>
    /// Apply data type <paramref name="dataType"/> at <paramref name="address"/> (by name or path).
    /// The change is made in memory, on any open program,
    /// whether or not that program can be saved: <see cref="SaveProgramAsync"/> says which can.
    /// </summary>
    /// <param name="address">Where to apply the type (hex).</param>
    /// <param name="dataType">Name or path of the type, e.g. <c>"float"</c> or <c>"/MyStructs/Header"</c>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">
    /// It cannot be applied there: among the reasons, data just before it held short of its type's length by what stands
    /// there, which the clear would let grow into it. Nothing is changed by such a refusal.
    /// </exception>
    /// <exception cref="UnknownDataTypeException">No type has that name or spelling, and nothing is changed.</exception>
    public async Task<AppliedDataType> ApplyDataTypeAsync(string address, string dataType, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataType);
        var reply = await _client.ApplyDataTypeAsync(
            new ApplyDataTypeRequest { Address = address, DataType = dataType }, cancellationToken: ct);
        if (!reply.Success || reply.Data is null)
        {
            var message = $"ApplyDataType failed: {reply.Error}";
            throw reply.UnknownType ? new UnknownDataTypeException(dataType, message) : new GhidraException(message);
        }
        return new AppliedDataType
        {
            Data = ToDataItem(reply.Data),
            Replaced = Replaced(reply.Replaced),
            ResolvedPath = reply.Resolved,
            Displaced = reply.Displaced,
        };
    }

    /// <summary>What <see cref="ApplyDataTypeAsync"/> would take at <paramref name="address"/>, with nothing written.</summary>
    /// <param name="address">Where the type would start.</param>
    /// <param name="dataType">The type, spelled as for <see cref="ApplyDataTypeAsync"/>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">Whatever <see cref="ApplyDataTypeAsync"/> would refuse before it cleared anything.</exception>
    /// <exception cref="UnknownDataTypeException">No type has that name or spelling.</exception>
    /// <exception cref="DataHeldShortException">Data just before the place is held short of its type's length by what stands
    /// there, and would grow into it: the exception carries that data.</exception>
    public async Task<DataTypePreview> PreviewDataTypeAsync(string address, string dataType, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataType);
        var reply = await _client.PreviewDataTypeAsync(
            new PreviewDataTypeRequest { Address = address, DataType = dataType }, cancellationToken: ct);
        if (!reply.Success)
        {
            var message = $"PreviewDataType failed: {reply.Error}";
            throw reply.UnknownType ? new UnknownDataTypeException(dataType, message)
                : reply.HeldShort is { } held ? new DataHeldShortException(ToTakenData(held), message)
                : new GhidraException(message);
        }
        return new DataTypePreview
        {
            Replaced = Replaced(reply.Replaced),
            Displaced = reply.Displaced,
            FirstInstruction = NullIfEmpty(reply.FirstInstruction),
            Taken = [.. reply.Taken.Select(ToTakenData)],
        };
    }

    private static TakenData ToTakenData(Protocol.TakenData data) => new()
    {
        Address = data.Address,
        DataType = data.DataType,
        Length = data.Length,
        MadeOf = [.. data.MadeOf],
    };
}
