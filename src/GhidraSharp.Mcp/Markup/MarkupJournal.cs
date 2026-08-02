using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>One recorded mutation the agent made through the server.</summary>
/// <param name="Timestamp">UTC ISO-8601 instant.</param>
/// <param name="Sha256">Content sha of the program the edit was made on.</param>
/// <param name="Actor">Who made it — always <c>agent</c> for edits through this server.</param>
/// <param name="Tool">The tool that made it (rename, comment, set_type, run_script, ...).</param>
/// <param name="Action">A short verb for the change.</param>
/// <param name="Address">The address it applies to (empty for whole-program actions like run_script).</param>
/// <param name="Old">
/// What the edit replaced, as the mutation itself reported it — <c>null</c> when there was nothing
/// there. It comes from the write's own reply rather than a read, because a read afterwards finds the
/// new value and a read before leaves a window. Without it the answer to "what was here" has to be
/// reconstructed by replaying every entry for the address in order; with it one entry answers. It is
/// the only record at all when the prior value was not the agent's — an analyzer's applied type, a
/// name from the import — which is the normal case for <c>set_type</c>.
/// </param>
/// <param name="New">New value / payload (for run_script, the full script text).</param>
public sealed record MarkupEntry(
    [property: JsonPropertyName("ts")] string Timestamp,
    [property: JsonPropertyName("sha256")] string Sha256,
    [property: JsonPropertyName("actor")] string Actor,
    [property: JsonPropertyName("tool")] string Tool,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("address")] string Address,
    [property: JsonPropertyName("old")] string? Old,
    [property: JsonPropertyName("new")] string? New);

/// <summary>
/// Append-only journal of every mutation the agent makes — the irreplaceable analyst labour that
/// must NOT live only inside the regenerable <c>.gpr</c>. Kept in its own content-addressed root,
/// physically separate from the persist store, so deleting/rebuilding the project cache never
/// touches it. Read-only from the agent's side; reverting is a human CLI operation, not a tool, so
/// a hijacked agent can't rewrite history.
/// </summary>
public sealed class MarkupJournal(string baseDir) : IDisposable
{
    private static readonly JsonSerializerOptions Json = new() { DefaultIgnoreCondition = JsonIgnoreCondition.Never };
    private readonly SemaphoreSlim _writeLock = new(1, 1);

    /// <inheritdoc/>
    public void Dispose() => _writeLock.Dispose();

    /// <summary>The journal file for a program (<c>&lt;base&gt;/&lt;aa&gt;/&lt;sha&gt;.jsonl</c>).</summary>
    public string PathFor(string sha256) => Path.Combine(baseDir, sha256[..2], sha256 + ".jsonl");

    /// <summary>Append one entry, stamping the current UTC time. Serialized within the process.</summary>
    public async Task AppendAsync(string sha256, string actor, string tool, string action, string address, string? old, string? @new, CancellationToken ct)
    {
        var entry = new MarkupEntry(
            DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
            sha256, actor, tool, action, address, old, @new);
        var line = JsonSerializer.Serialize(entry, Json) + "\n";
        var path = PathFor(sha256);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);

        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await File.AppendAllTextAsync(path, line, Encoding.UTF8, ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    /// <summary>Read a program's journal, newest entries not reordered (append order = chronological).</summary>
    public async Task<IReadOnlyList<MarkupEntry>> ReadAsync(string sha256, CancellationToken ct)
    {
        var path = PathFor(sha256);
        if (!File.Exists(path))
        {
            return [];
        }
        var lines = await File.ReadAllLinesAsync(path, Encoding.UTF8, ct).ConfigureAwait(false);
        var entries = new List<MarkupEntry>(lines.Length);
        foreach (var line in lines)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }
            // One torn line — a kill mid-append, or two server instances interleaving writes — must
            // not make the whole history unreadable. This is the store the project cache cannot
            // regenerate, so a damaged line is skipped, never fatal.
            try
            {
                var entry = JsonSerializer.Deserialize<MarkupEntry>(line, Json);
                if (entry is not null)
                {
                    entries.Add(entry);
                }
            }
            catch (JsonException)
            {
                entries.Add(new MarkupEntry("", "", "unreadable", "", "damaged-journal-line", "", null, line));
            }
        }
        return entries;
    }
}
