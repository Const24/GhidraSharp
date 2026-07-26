using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Open/close a program and get its section layout — the session lifecycle tools.</summary>
[McpServerToolType]
public sealed class ProgramTools
{
    [McpServerTool(Name = "open_program", ReadOnly = false)]
    [Description(
        "Open a binary (by content sha or path) and get a program_id for every other tool. The first " +
        "open of an uncached binary blocks through import and full analysis (minutes); a cached reopen " +
        "is fast. Pass writable:true only when you intend to edit.")]
    public static async Task<object> OpenProgram(
        SessionManager sessions,
        [Description("A content sha256 (already cached) or a path to the binary.")] string program,
        [Description("Open for modification (needed by the write tools); default read-only.")] bool writable = false,
        CancellationToken ct = default)
    {
        var s = await sessions.OpenAsync(program, writable, ct).ConfigureAwait(false);
        return new { program_id = s.ProgramId, sha = s.Sha256, writable = s.Writable };
    }

    [McpServerTool(Name = "list_programs", ReadOnly = true)]
    [Description(
        "What is currently open: program_id, sha, writability and whether it has unsaved markup. " +
        "Call this to recover a program_id you no longer have — re-opening to get one back is how " +
        "unsaved work gets put at risk.")]
    public static object ListPrograms(SessionManager sessions) =>
        sessions.OpenSessions().Select(s => new
        {
            program_id = s.ProgramId,
            sha = s.Sha256,
            program = s.ProgramName,
            source = s.SourcePath,
            writable = s.Writable,
            unsaved_changes = s.IsDirty,
        }).ToList();

    [McpServerTool(Name = "close_program", Destructive = true)]
    [Description("Close a program and free its slot; unsaved markup blocks the close unless force:true discards it.")]
    public static async Task<string> CloseProgram(
        SessionManager sessions,
        [Description("The program_id to close.")] string programId,
        [Description("Discard unsaved changes instead of refusing to close.")] bool force = false,
        CancellationToken ct = default)
    {
        await sessions.CloseAsync(programId, force, ct).ConfigureAwait(false);
        return "closed";
    }

    [McpServerTool(Name = "memory_map", ReadOnly = true)]
    [Description("List the program's memory blocks/sections — name, address range, size and permissions.")]
    public static async Task<object> MemoryMap(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var blocks = await s.Client.ListMemoryBlocksAsync(ct).ConfigureAwait(false);
        return blocks.Select(b => new
        {
            name = b.Name,
            start = b.Start,
            end = b.End,
            size = b.Size,
            initialized = b.Initialized,
            read = b.Read,
            write = b.Write,
            execute = b.Execute,
        }).ToList();
    }
}
