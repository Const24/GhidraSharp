using System.ComponentModel;
using System.Text.Json.Serialization;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>One field of a struct stated to define_struct.</summary>
/// <param name="Offset">Where it starts, in bytes from the struct's start.</param>
/// <param name="Type">Its type, spelled as set_type takes one.</param>
/// <param name="Name">Its name; omitted, Ghidra's default for a field at that offset.</param>
public sealed record StructFieldEntry(
    [property: JsonPropertyName("offset"), Description("Where the field starts, in bytes from the struct's start.")] int Offset,
    [property: JsonPropertyName("type"), Description("Its type as set_type spells one: 'short', 'char[16]', 'int *', a named type.")] string Type,
    [property: JsonPropertyName("name"), Description("Its name; omit for Ghidra's default.")] string? Name = null);
