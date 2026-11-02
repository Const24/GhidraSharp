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
    /// Apply data type <paramref name="dataType"/> at <paramref name="address"/> (by name or path).
    /// The program must be opened writable; the change is in-memory unless saved.
    /// </summary>
    /// <param name="address">Where to apply the type (hex).</param>
    /// <param name="dataType">Name or path of the type, e.g. <c>"float"</c> or <c>"/MyStructs/Header"</c>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">Unknown type, read-only program, or it cannot be applied there.</exception>
    public async Task<AppliedDataType> ApplyDataTypeAsync(string address, string dataType, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataType);
        var reply = await _client.ApplyDataTypeAsync(
            new ApplyDataTypeRequest { Address = address, DataType = dataType }, cancellationToken: ct);
        if (!reply.Success || reply.Data is null)
        {
            throw new GhidraException($"ApplyDataType failed: {reply.Error}");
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
    public async Task<DataTypePreview> PreviewDataTypeAsync(string address, string dataType, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataType);
        var reply = await _client.PreviewDataTypeAsync(
            new PreviewDataTypeRequest { Address = address, DataType = dataType }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"PreviewDataType failed: {reply.Error}");
        }
        return new DataTypePreview
        {
            Replaced = Replaced(reply.Replaced),
            Displaced = reply.Displaced,
            FirstInstruction = NullIfEmpty(reply.FirstInstruction),
        };
    }
}
