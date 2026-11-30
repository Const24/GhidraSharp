using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

// Reads of the markup a program holds now, whoever wrote it. The journal, markup_history, has the edits instead (D-B2-7).
public sealed partial class NavigationTools
{
    [McpServerTool(Name = "list_comments", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "The comments a program stores, read back: at one address, from start through end, or with none of the three over the " +
        "whole program, in address order. A row is an address that holds a comment, with the text of each slot it has, eol, pre, " +
        "post, plate and repeatable, and the function whose body holds the address. It gives what is in the program now, " +
        "whoever wrote it: comment, transfer_markup, replay_markup, a script, analysis or the importer; markup_history has " +
        "the edits. decompile's C, and function's decompilation with it, carries the pre comments and the one plate comment " +
        "at a function's entry; no other reply carries any, listing among them, so an eol comment, the slot comment writes by " +
        "default, reads back here. A comment sits at the very address it was set at. " +
        "Paginated by next_start: pass it as start, and it is null when the range is done.")]
    public static async Task<object> ListComments(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("One address to read the comments at (hex). Not with start or end.")] string? address = null,
        [Description("The first address of a range (hex); omit for the lowest in memory.")] string? start = null,
        [Description("The last address of a range (hex), included; omit for the highest in memory.")] string? end = null,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ListCommentsOf(lease.Session.Client, address, start, end, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> ListCommentsOf(
        GhidraClient client, string? address, string? start, string? end, int limit, CancellationToken ct)
    {
        var one = !string.IsNullOrWhiteSpace(address);
        var from = string.IsNullOrWhiteSpace(start) ? null : start;
        var through = string.IsNullOrWhiteSpace(end) ? null : end;
        // Refused rather than one of them winning: a caller who gave both meant something by each.
        if (one && (from is not null || through is not null))
        {
            throw new McpException("address reads one place, and start and end bound a range: give address alone, or start, end or both.");
        }
        limit = limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit);
        var page = await client.ListCommentsAsync(one ? address : from, one ? address : through, limit, ct).ConfigureAwait(false);
        // Only a page with a row pays for the function list (D101).
        var functions = page.Addresses.Count > 0
            ? FunctionIndex.Of(await client.ListFunctionsAsync(false, ct).ConfigureAwait(false))
            : null;
        return new
        {
            items = page.Addresses.Select(c =>
            {
                var holder = functions?.Containing(c.Address);
                return new
                {
                    address = c.Address,
                    function = holder?.Name,
                    function_entry = holder?.EntryPoint,
                    eol = Slot(c.Comments.Eol),
                    pre = Slot(c.Comments.Pre),
                    post = Slot(c.Comments.Post),
                    plate = Slot(c.Comments.Plate),
                    repeatable = Slot(c.Comments.Repeatable),
                };
            }).ToList(),
            limit,
            next_start = page.NextStart,
            absence = page.Addresses.Count > 0 ? null : new
            {
                scope = (one ? $"no comment is stored at {address}" : "no comment is stored at an address of the range that memory holds") +
                    ": a comment is found at the address it was set at and at no other, so one set inside an instruction or a data " +
                    "item is not at that item's start.",
            },
        };
    }

    private static string? Slot(string text) => text.Length == 0 ? null : text;

    [McpServerTool(Name = "list_bookmarks", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "The bookmarks at an address, of every type, each with its type, category and text: a Note that bookmark wrote, and what " +
        "Ghidra left there, such as the Error bookmark where decoding stopped. define_function's decoding_stopped names that " +
        "place; where it is outside memory the bookmark is on the instruction that flowed there. It reads one address and " +
        "lists no range, so the address comes from another reply: decoding_stopped, a row of markup_history, or the place " +
        "bookmark was called with.")]
    public static async Task<object> ListBookmarks(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The address to read the bookmarks at (hex).")] string address,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ListBookmarksOf(lease.Session.Client, address, ct).ConfigureAwait(false);
    }

    internal static async Task<object> ListBookmarksOf(GhidraClient client, string address, CancellationToken ct)
    {
        var bookmarks = await client.GetBookmarksAsync(address, ct).ConfigureAwait(false);
        // Only an empty reply pays this call: it says the address was read as the caller meant it.
        var at = bookmarks.Count > 0 ? null : await client.DescribeAddressAsync(address, ct).ConfigureAwait(false);
        return new
        {
            items = bookmarks.Select(b => new { address = b.Address, type = b.Type, category = Slot(b.Category), text = Slot(b.Comment) }).ToList(),
            absence = at is null ? null : new
            {
                address = at.Address,
                address_in_memory = at.MemoryBlock is not null,
                scope = "only a bookmark at this very address is read: one on the instruction before or after is not found from here.",
            },
        };
    }
}
