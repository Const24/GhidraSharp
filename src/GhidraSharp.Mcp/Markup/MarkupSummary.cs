using System.Globalization;
using System.Text;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>
/// What a program's journal says about the markup its project may hold. An import line starts a new
/// project, so what came before it cannot be in this one. A writable open means a new JVM took the
/// project from disk, so a save vouches only for the edits between it and the writable open above it.
/// A line another actor wrote records an old fact, and is none of these.
/// </summary>
/// <param name="Edits">Typed edits on record, across every import.</param>
/// <param name="Scripts">Script runs on record. Apart from the edits: what a script changed is not recorded.</param>
/// <param name="Last">When the newest edit or script run happened.</param>
/// <param name="Unsaved">Edits since the last writable open with no save after them.</param>
/// <param name="Lost">Edits since the last import that no save reached before the next writable open.</param>
/// <param name="SaveUnknown">Edits since the last import that no line says a save reached or missed: format 1 recorded no saves, and a save attempt with no save after it may have landed.</param>
/// <param name="BeforeLastImport">Edits above the last import, which this project does not hold until a replay that completes puts them back.</param>
/// <param name="Replayed">Edits replays have written into this project since its import, applied or kept over a conflict; they count as unsaved until a save.</param>
/// <param name="FreshlyImported">The project was imported after everything on record.</param>
/// <param name="DamagedLines">Lines that could not be read, and may have been edits.</param>
/// <param name="Quarantined">Projects set aside as damaged whose folders are still there, each of which may hold saved markup.</param>
/// <param name="Note">The same, in words, for a reader that has not read this format.</param>
/// <param name="Analyses">Runs of analyze on record, across every import, whose functions a replay does not make again.</param>
internal sealed record MarkupSummary(
    int Edits,
    int Scripts,
    string? Last,
    int Unsaved,
    int Lost,
    int SaveUnknown,
    int BeforeLastImport,
    int Replayed,
    bool FreshlyImported,
    int DamagedLines,
    IReadOnlyList<PersistStore.QuarantinedEntry> Quarantined,
    string Note,
    int Analyses = 0)
{
    internal bool HasAnything => Edits > 0 || Scripts > 0 || Analyses > 0 || DamagedLines > 0 || Quarantined.Count > 0;

    internal static MarkupSummary Of(IReadOnlyList<MarkupEntry> entries)
    {
        int edits = 0, scripts = 0, analyses = 0, damaged = 0, format1Edits = 0;
        int unsaved = 0, carriedByAttempt = 0, lost = 0, saveUnknown = 0, beforeImport = 0, sinceImport = 0, replayed = 0;
        bool imported = false, replayCutOff = false;
        string? last = null;
        List<PersistStore.QuarantinedEntry> quarantined = [];

        foreach (var entry in entries)
        {
            if (entry.Kind == MarkupEntry.DamagedKind)
            {
                damaged++;
                sinceImport++;
            }
            else if (entry.Actor != MarkupEntry.Agent)
            {
                continue;
            }
            else if (entry.IsEdit)
            {
                edits++;
                sinceImport++;
                last = entry.Timestamp;
                if (entry.Version == 1)
                {
                    format1Edits++;
                    saveUnknown++;
                }
                else
                {
                    unsaved++;
                }
            }
            else if (entry.Kind == MarkupEntry.RunScriptKind)
            {
                scripts++;
                sinceImport++;
                last = entry.Timestamp;
            }
            else if (entry.Kind == MarkupEntry.AnalyzeKind)
            {
                analyses++;
                sinceImport++;
                last = entry.Timestamp;
            }
            else if (entry.Kind == MarkupEntry.SaveAttemptKind)
            {
                carriedByAttempt = unsaved;
            }
            else if (entry.Kind == MarkupEntry.SaveKind)
            {
                unsaved = 0;
                carriedByAttempt = 0;
            }
            else if (entry.Kind == MarkupEntry.WritableOpenKind)
            {
                saveUnknown += carriedByAttempt;
                lost += unsaved - carriedByAttempt;
                unsaved = 0;
                carriedByAttempt = 0;
            }
            else if (entry.Kind == MarkupEntry.QuarantineKind)
            {
                // Said for as long as the folder is there: taking it away is how its owner says it is dealt with.
                if (entry.Detail("path") is { } path && Directory.Exists(path))
                {
                    quarantined.Add(new PersistStore.QuarantinedEntry(path, entry.Detail("reason") ?? ""));
                }
            }
            else if (entry.Kind == MarkupEntry.ReplayKind)
            {
                // What it wrote is as unsaved as any edit, and keeping the journal's value over a conflict wrote it too.
                var wrote = entry.DetailCount("applied")
                    + (entry.Detail("onConflict") == "keep_journal" ? entry.DetailCount("conflicts") : 0);
                replayed += wrote;
                unsaved += wrote;
                sinceImport++;
                last = entry.Timestamp;
                // A pass that completed left those edits in this project, or in the row that said why not; one cut off may have left any of them out.
                replayCutOff = entry.DetailFlag("completed") == false;
                if (!replayCutOff)
                {
                    beforeImport = 0;
                }
            }
            else if (entry.Kind == MarkupEntry.ImportKind)
            {
                imported = true;
                beforeImport = edits;
                replayCutOff = false;
                replayed = 0;
                sinceImport = 0;
                unsaved = 0;
                carriedByAttempt = 0;
                lost = 0;
                saveUnknown = 0;
            }
        }
        saveUnknown += carriedByAttempt;
        unsaved -= carriedByAttempt;

        var fresh = imported && sinceImport == 0;
        return new MarkupSummary(
            edits, scripts, last, unsaved, lost, saveUnknown, beforeImport, replayed, fresh, damaged, quarantined,
            Describe(edits, format1Edits, scripts, analyses, unsaved, lost, saveUnknown, beforeImport, replayCutOff, replayed, fresh, damaged, quarantined.Count),
            analyses);
    }

    private static string Describe(
        int edits, int format1Edits, int scripts, int analyses, int unsaved, int lost, int saveUnknown, int beforeImport, bool replayCutOff, int replayed, bool fresh,
        int damaged, int quarantined)
    {
        var note = new StringBuilder("markup_history lists what is on record for this binary.");
        if (edits > format1Edits)
        {
            note.Append(format1Edits > 0 ? " Each v:2 edit says what it replaced" : " Each edit says what it replaced");
            note.Append(", and a define_function the function it took its body from, if any.");
        }
        if (format1Edits > 0)
        {
            note.Append(" On a v:1 row, old_captured:false means the replaced value was not recorded, not that nothing was there.");
        }
        if (fresh)
        {
            note.Append(" This project was imported after all of it, so none of that markup is in it: the journal is what is left, and replay_markup puts it back.");
        }
        else if (beforeImport > 0)
        {
            Count(
                note,
                replayCutOff
                    ? "Edits from before the last import, which the last replay_markup stopped part way through putting back, so some may not be in this project until a replay_markup completes"
                    : "Edits from before the last import, which are not in this project until replay_markup puts them back",
                beforeImport);
        }
        if (replayed > 0)
        {
            Count(note, "Edits replay_markup wrote into this project", replayed);
        }
        if (unsaved > 0)
        {
            Count(note, "Edits with no save after them, gone unless list_programs shows unsaved_changes on this program", unsaved);
        }
        if (lost > 0)
        {
            Count(note, "Edits that no save reached before the JVM holding them went away, so they are not in this project", lost);
        }
        if (saveUnknown > 0)
        {
            Count(note, "Edits in format 1, which recorded no saves, or above a save_attempt with no save after it, so whether they reached this project is unknown", saveUnknown);
        }
        if (scripts > 0)
        {
            note.Append(" A script's effects are not recorded, only its source and outcome.");
        }
        if (analyses > 0)
        {
            Count(note, "Runs of analyze, each recording what it ran with and the functions and instructions either side; a save keeps what they made, as it keeps an edit, and replay_markup does not run them again", analyses);
        }
        if (damaged > 0)
        {
            Count(note, "Lines that could not be read", damaged);
        }
        if (quarantined > 0)
        {
            Count(note, "Damaged projects set aside under quarantined, which nothing here reads and which may hold saved markup", quarantined);
        }
        return note.ToString();

        static void Count(StringBuilder text, string what, int count) =>
            text.Append(' ').Append(what).Append(": ").Append(count.ToString(CultureInfo.InvariantCulture)).Append('.');
    }
}
