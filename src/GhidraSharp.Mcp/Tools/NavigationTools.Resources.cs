using System.ComponentModel;
using System.Globalization;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class NavigationTools
{
    private const int StringTableType = 6;

    [McpServerTool(Name = "resources", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "A PE image's resources, read from the resource directory in program memory, not from what the loader " +
        "marked up. A string table gives a row per string, with the id a program loads it by and its block; a " +
        "version resource gives its fixed part, its strings and its translations under version; any other resource " +
        "gives where its data is and its size, for read_bytes. A resource that could not be read in full says why " +
        "in error. Paginated. An empty reply carries absence: executable_format, whether it is a PE image, and the " +
        "directory's address; only a PE image has resources.")]
    public static async Task<object> Resources(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description(
            "The type: a number, a predefined name with or without RT_ (RT_STRING, STRING, VERSION), STRINGTABLE, " +
            "VERSIONINFO, or a type's own name; case-insensitive. Null lists every type.")] string? type = null,
        [Description(
            "With a string table type, a string's id; otherwise a resource's number or name. Null lists every one.")] string? id = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ResourcesOf(lease.Session.Client, type, id, offset, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> ResourcesOf(
        GhidraClient client, string? type, string? id, int offset, int limit, CancellationToken ct)
    {
        // A string's id is what a program loads it by, but the directory files strings by block: string n is in
        // block n / 16 + 1, so the server is asked for the block and the block is cut to the string here.
        var stringId = IsStringTable(type) ? ResourceNumber(id) : null;
        var blockId = stringId is { } s ? ((s / 16) + 1).ToString(CultureInfo.InvariantCulture) : id;
        var found = await client.ListResourcesAsync(type, blockId, ct).ConfigureAwait(false);

        var rows = new List<object>();
        foreach (var r in found.Resources)
        {
            if (stringId is not null && r.TypeId != StringTableType)
            {
                continue;
            }
            if (r.TypeId == StringTableType)
            {
                rows.AddRange(r.Strings
                    .Where(str => stringId is null || str.Id == stringId)
                    .Select(str => new { type = r.TypeName, id = str.Id, block = r.Id, language = r.Language, address = str.Address, text = str.Text }));
                if (r.Error is not null)
                {
                    rows.Add(new { type = r.TypeName, block = r.Id, language = r.Language, address = r.Address, size = r.Size, error = r.Error });
                }
                continue;
            }
            rows.Add(new
            {
                type = r.TypeName.Length > 0 ? r.TypeName : r.TypeId.ToString(CultureInfo.InvariantCulture),
                type_id = r.TypeId,
                id = r.Name is null ? r.Id : (int?)null,
                name = r.Name,
                language = r.Language,
                address = r.Address,
                size = r.Size,
                version = r.Version is { } v ? new
                {
                    @fixed = v.Fixed is { } f ? new
                    {
                        file_version = f.FileVersion,
                        product_version = f.ProductVersion,
                        file_flags_mask = f.FileFlagsMask,
                        file_flags = f.FileFlags,
                        file_os = f.FileOs,
                        file_type = f.FileType,
                        file_subtype = f.FileSubtype,
                        file_date = f.FileDate,
                    } : null,
                    strings = v.Strings.Select(vs => new { table = vs.Table, key = vs.Key, value = vs.Value }).ToList(),
                    translations = v.Translations,
                } : null,
                error = r.Error,
            });
        }

        var page = Paginate.Of(rows, offset, limit);
        return rows.Count > 0
            ? page
            : page with
            {
                Absence = new
                {
                    executable_format = found.ExecutableFormat,
                    portable_executable = found.IsPortableExecutable,
                    directory_address = found.DirectoryAddress,
                },
            };
    }

    // Every form the server reads as the string table type, so a string's id is never sent where a block's belongs.
    private static bool IsStringTable(string? type) =>
        ResourceNumber(type) == StringTableType
        || type?.Trim().ToUpperInvariant() is "RT_STRING" or "STRING" or "STRINGTABLE";

    // A number as the server reads one in a filter: decimal, or hex after 0x.
    private static int? ResourceNumber(string? text)
    {
        var t = text?.Trim() ?? "";
        var hex = t.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        return int.TryParse(hex ? t[2..] : t, hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None,
            CultureInfo.InvariantCulture, out var n) ? n : null;
    }
}
