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
        "Open a binary (by content sha or path) and get a program_id for every other tool. The id stays " +
        "valid until you close it — keep it. Opening the same binary again returns the same id. The first " +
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
        "Every program this server knows: program_id, sha, writability, whether it has unsaved markup, " +
        "and whether it is resident (holding a JVM) or suspended. A program_id stays valid until you " +
        "close it — a suspended program comes back by itself on the next call that uses it.")]
    public static object ListPrograms(SessionManager sessions) =>
        sessions.OpenSessions().Select(s => new
        {
            program_id = s.ProgramId,
            sha = s.Sha256,
            program = s.ProgramName,
            source = s.SourcePath,
            writable = s.Writable,
            unsaved_changes = s.IsDirty,
            // Suspended is not closed: the id still works, the next call through it just pays a few
            // seconds to bring the JVM back from the cache.
            resident = s.IsResident,
            resumes = s.ResumeCount,
        }).ToList();

    [McpServerTool(Name = "close_program", Destructive = true)]
    [Description(
        "Forget a program and drop its program_id; unsaved markup blocks this unless force:true discards " +
        "it. Not needed to free memory — idle programs are suspended automatically and a suspended one " +
        "costs nothing.")]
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
