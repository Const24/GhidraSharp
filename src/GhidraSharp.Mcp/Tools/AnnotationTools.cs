using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>
/// Markup that records findings back onto the program. Every mutation is journaled before it is
/// applied and marks the session dirty; all require a program opened with writable:true.
/// </summary>
[McpServerToolType]
public sealed class AnnotationTools
{
    [McpServerTool(Name = "rename", Destructive = true)]
    [Description(
        "Rename a symbol — a function, label or global — identified by its address or by its current " +
        "name. Journaled; needs a writable program.")]
    public static async Task<string> Rename(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description("Address of the symbol (hex), or its current name.")] string addressOrCurrentName,
        [Description("The new name.")] string name,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        await journal.AppendAsync(s.Sha256, "agent", "rename", "rename", addressOrCurrentName, null, name, ct)
            .ConfigureAwait(false);
        // A symbol the agent found through list_functions is in hand by name, not address; making it
        // resolve the address first is an extra call and an easy place to pass the wrong argument.
        if (addressOrCurrentName.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            await s.Client.RenameSymbolAtAsync(addressOrCurrentName, name, ct).ConfigureAwait(false);
        }
        else
        {
            await s.Client.RenameSymbolByNameAsync(addressOrCurrentName, name, ct).ConfigureAwait(false);
        }
        s.IsDirty = true;
        return "renamed";
    }

    [McpServerTool(Name = "comment", Destructive = true)]
    [Description("Set a comment of the given type (Eol, Pre, Post, Plate, Repeatable) at an address; empty text clears it. Journaled; needs a writable program.")]
    public static async Task<string> Comment(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description("The address (hex).")] string address,
        [Description("The comment text; empty clears it.")] string text,
        [Description("Comment type: Eol (default), Pre, Post, Plate, or Repeatable.")] string commentType = "Eol",
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        var type = ParseCommentType(commentType);
        await journal.AppendAsync(s.Sha256, "agent", "comment", "comment", address, null, text, ct).ConfigureAwait(false);
        await s.Client.SetCommentAsync(address, type, text, ct).ConfigureAwait(false);
        s.IsDirty = true;
        return "comment set";
    }

    [McpServerTool(Name = "bookmark", Destructive = true)]
    [Description("Add a Note bookmark at an address, with an optional category and note. Journaled; needs a writable program.")]
    public static async Task<string> Bookmark(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description("The address (hex).")] string address,
        [Description("Optional note text.")] string? note = null,
        [Description("Optional category.")] string? category = null,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        await journal.AppendAsync(s.Sha256, "agent", "bookmark", "bookmark", address, null, note, ct).ConfigureAwait(false);
        await s.Client.SetBookmarkAsync(address, note ?? "", category ?? "", BookmarkType.Note, ct).ConfigureAwait(false);
        s.IsDirty = true;
        return "bookmarked";
    }

    [McpServerTool(Name = "set_type", Destructive = true)]
    [Description("Apply a named data type at an address (by name or path). Journaled; needs a writable program.")]
    public static async Task<string> SetType(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description("Where to apply the type (hex).")] string address,
        [Description("Type name or path, e.g. 'float' or '/MyStructs/Header'.")] string type,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        await journal.AppendAsync(s.Sha256, "agent", "set_type", "set_type", address, null, type, ct).ConfigureAwait(false);
        await s.Client.ApplyDataTypeAsync(address, type, ct).ConfigureAwait(false);
        s.IsDirty = true;
        return "type applied";
    }

    [McpServerTool(Name = "save_program")]
    [Description("Persist the program's markup to its project on disk; needs a writable program.")]
    public static async Task<string> SaveProgram(
        SessionManager sessions,
        [Description("The program_id to save.")] string programId,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        await s.Client.SaveProgramAsync(ct).ConfigureAwait(false);
        s.IsDirty = false;
        return "saved";
    }

    [McpServerTool(Name = "markup_history", ReadOnly = true)]
    [Description("The append-only journal of every mutation made to this program through the server; paginated.")]
    public static async Task<object> MarkupHistory(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to query.")] string programId,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description("Maximum rows to return.")] int limit = 100,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var all = await journal.ReadAsync(s.Sha256, ct).ConfigureAwait(false);
        return Paginate.Of(all, offset, limit);
    }

    private static void RequireWritable(ProgramSession s)
    {
        if (!s.Writable)
        {
            throw new McpException("open_program with writable:true to edit");
        }
    }

    private static CommentType ParseCommentType(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return CommentType.Eol;
        }
        return Enum.TryParse<CommentType>(value, ignoreCase: true, out var type)
            ? type
            : throw new McpException($"unknown commentType '{value}'; use Eol, Pre, Post, Plate, or Repeatable");
    }
}
