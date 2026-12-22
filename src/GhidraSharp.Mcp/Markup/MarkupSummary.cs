using System.Globalization;
using System.Text;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>
/// What a program's journal says about the markup its project may hold. An import line starts a new
/// project, so what came before it cannot be in this one, and so does an import the store's entry records
/// and no line does, at the time the record gives. A writable open means a new JVM took the
/// project from disk, so a save vouches only for the edits between it and the writable open above it.
/// A line another actor wrote records an old fact, and is none of these.
/// </summary>
/// <param name="Edits">Typed edits on record, across every import.</param>
/// <param name="Scripts">Script runs on record. Apart from the edits: what a script changed is not recorded.</param>
/// <param name="Last">When the newest edit or script run happened.</param>
/// <param name="Unsaved">Edits since the last writable open with no save after them.</param>
/// <param name="Lost">Edits since the last import that no save reached before the next writable open.</param>
/// <param name="SaveUnknown">Edits since the last import that no line says a save reached or missed: format 1 recorded no saves, and a save attempt with no save after it may have landed.</param>
/// <param name="BeforeLastImport">Edits in this version's form above the last import, which this project does not hold until a replay that completes puts them back. One in another form is not among them: a replay never applies it.</param>
/// <param name="Replayed">Edits replays have written into this project since its import, applied or kept over a conflict; they count as unsaved until a save.</param>
/// <param name="FreshlyImported">The project was imported after everything on record.</param>
/// <param name="DamagedLines">Lines that could not be read, and may have been edits.</param>
/// <param name="Quarantined">Projects set aside as damaged whose folders are still there, each of which may hold saved markup.</param>
/// <param name="Note">The same, in words, for a reader that has not read this format.</param>
/// <param name="Analyses">Runs of analyze on record, across every import, whose functions a replay does not make again.</param>
/// <param name="UnrecordedImport">The import the store's entry is of, where no line here records it: another process made it, after the lines above it.</param>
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
    int Analyses = 0,
    PersistStore.ImportProvenance? UnrecordedImport = null)
{
    internal bool HasAnything => Edits > 0 || Scripts > 0 || Analyses > 0 || DamagedLines > 0 || Quarantined.Count > 0;

    // Why a folder no line here names was set aside: the process that moved it wrote no line here.
    internal const string SetAsideElsewhere = "set aside by another process, such as a batch run, which told its own caller why";

    // A line from a build that wrote no imported_at, and the record its own import wrote just after it.
    private static readonly TimeSpan SameImportSlack = TimeSpan.FromMinutes(1);

    /// <summary>What the journal says, read beside the store's entry of the same key: its import and its set-aside folders.</summary>
    /// <param name="entries">The journal's lines, in order.</param>
    /// <param name="store">The store the program's entry is in.</param>
    /// <param name="key">The program's store key.</param>
    /// <param name="copy">The copy the summary is read on, or <c>null</c> when it is read on the program itself.</param>
    internal static MarkupSummary Of(IReadOnlyList<MarkupEntry> entries, PersistStore store, string key, CopyOf? copy = null) =>
        Of(entries, store.ReadImportedBy(key), store.QuarantinedFolders(key), copy);

    /// <summary>
    /// A read-only copy the summary is read on: the journal is its parent's, so the note says which of what it counts the
    /// copy holds, and points at the parent for what lives in a session.
    /// </summary>
    /// <param name="ParentId">The program_id of the program the copy was taken of.</param>
    /// <param name="AsImported">The copy is of the program as its import left it, rather than as last saved.</param>
    /// <param name="TakenUtc">When the copy was taken: what a save reached after that is not in it.</param>
    /// <param name="Snapshot">
    /// The copy is a snapshot, under the program_id the project would have here: on this server that id is the copy, so
    /// what lives in a session can live only in a process that holds the project.
    /// </param>
    /// <param name="HeldByAnotherProcess">
    /// For a snapshot, whether another process held the project as the copy was taken; <c>null</c> where that could not
    /// be told.
    /// </param>
    internal sealed record CopyOf(string ParentId, bool AsImported, DateTime TakenUtc, bool Snapshot = false, bool? HeldByAnotherProcess = null);

    /// <summary>What the journal alone says.</summary>
    internal static MarkupSummary Of(IReadOnlyList<MarkupEntry> entries) => Of(entries, null, []);

    /// <param name="entries">The journal's lines, in order.</param>
    /// <param name="storeImport">Who made the import the store's entry is of, and when, or <c>null</c> where that is not recorded.</param>
    /// <param name="setAside">The folders the store's quarantine holds for this key.</param>
    /// <param name="copy">The copy the summary is read on, or <c>null</c> when it is read on the program itself.</param>
    internal static MarkupSummary Of(
        IReadOnlyList<MarkupEntry> entries, PersistStore.ImportProvenance? storeImport, IReadOnlyList<string> setAside, CopyOf? copy = null)
    {
        int edits = 0, scripts = 0, analyses = 0, damaged = 0, format1Edits = 0, otherFormEdits = 0, otherFormBeforeImport = 0;
        int unsaved = 0, carriedByAttempt = 0, lost = 0, saveUnknown = 0, beforeImport = 0, sinceImport = 0, replayed = 0;
        // Script runs and analyses with no save after them yet; what a save reached since the copy was taken, which it
        // lacks; and how many of unsaved, and of carriedByAttempt, are edits made since then.
        int unsavedRuns = 0, savedSinceCopy = 0, unsavedSinceCopy = 0, carriedSinceCopy = 0;
        bool imported = false, replayCutOff = false;
        string? last = null;
        List<PersistStore.QuarantinedEntry> quarantined = [];
        var unrecorded = UnrecordedImportOf(entries, storeImport);
        var unrecordedAt = unrecorded?.At;

        foreach (var entry in entries)
        {
            // A project made then holds nothing journaled before it, as a project an import line starts holds nothing above it.
            if (unrecordedAt is { } at && TimeOf(entry.Timestamp) > at)
            {
                StartImport();
                unrecordedAt = null;
            }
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
                otherFormEdits += OtherForm.Of(entry) is null ? 0 : 1;
                if (entry.Version == 1)
                {
                    format1Edits++;
                    saveUnknown++;
                }
                else
                {
                    unsaved++;
                    unsavedSinceCopy += SinceCopy(entry) ? 1 : 0;
                }
            }
            else if (entry.Kind == MarkupEntry.RunScriptKind)
            {
                scripts++;
                unsavedRuns++;
                sinceImport++;
                last = entry.Timestamp;
            }
            else if (entry.Kind == MarkupEntry.AnalyzeKind)
            {
                analyses++;
                unsavedRuns++;
                sinceImport++;
                last = entry.Timestamp;
            }
            else if (entry.Kind == MarkupEntry.SaveAttemptKind)
            {
                carriedByAttempt = unsaved;
                carriedSinceCopy = unsavedSinceCopy;
            }
            else if (entry.Kind == MarkupEntry.SaveKind)
            {
                // The line is written once the save is on disk, so one no later than the copy is of a save the copy holds.
                savedSinceCopy += SinceCopy(entry) ? unsaved + unsavedRuns : 0;
                StartUnsaved();
            }
            else if (entry.Kind == MarkupEntry.WritableOpenKind)
            {
                saveUnknown += carriedByAttempt;
                lost += unsaved - carriedByAttempt;
                StartUnsaved();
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
                unsavedSinceCopy += SinceCopy(entry) ? wrote : 0;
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
                StartImport();
            }
        }
        if (unrecordedAt is not null)
        {
            StartImport();
        }
        saveUnknown += carriedByAttempt;
        unsaved -= carriedByAttempt;
        unsavedSinceCopy -= carriedSinceCopy;

        // Named by folder, as the store's base may be spelled otherwise than when the line was written.
        var named = quarantined.Select(q => Path.GetFileName(q.Path)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        quarantined.AddRange(setAside.Where(dir => !named.Contains(Path.GetFileName(dir))).Select(dir => new PersistStore.QuarantinedEntry(dir, SetAsideElsewhere)));

        var fresh = imported && sinceImport == 0;
        return new MarkupSummary(
            edits, scripts, last, unsaved, lost, saveUnknown, beforeImport, replayed, fresh, damaged, quarantined,
            Describe(edits, format1Edits, otherFormEdits, otherFormBeforeImport, scripts, analyses, unsaved, unsavedSinceCopy, savedSinceCopy, lost, saveUnknown, beforeImport, replayCutOff, replayed, fresh, damaged, quarantined.Count, unrecorded, copy),
            analyses,
            unrecorded);

        void StartImport()
        {
            imported = true;
            // What a replay puts back: one in another form it names and never applies, and the note counts that apart.
            beforeImport = edits - otherFormEdits;
            // Not in this project, and no replay puts them back, so no replay clears this count.
            otherFormBeforeImport = otherFormEdits;
            replayCutOff = false;
            replayed = 0;
            sinceImport = 0;
            StartUnsaved();
            savedSinceCopy = 0;
            lost = 0;
            saveUnknown = 0;
        }

        void StartUnsaved()
        {
            unsaved = 0;
            carriedByAttempt = 0;
            unsavedRuns = 0;
            unsavedSinceCopy = 0;
            carriedSinceCopy = 0;
        }

        // A line with no readable time counts as written since: the note may call held work lacking, and never the reverse.
        bool SinceCopy(MarkupEntry entry) => copy is not null && !(TimeOf(entry.Timestamp) <= copy.TakenUtc);
    }

    // The store's import, where no import line here is it: a batch run's, or one into an entry another process healed, or
    // an entry moved out or a store wiped by hand. Only one later than the last import line counts: an older one says the
    // lines and the entry disagree, and the lines are read as they were.
    private static PersistStore.ImportProvenance? UnrecordedImportOf(IReadOnlyList<MarkupEntry> entries, PersistStore.ImportProvenance? storeImport)
    {
        if (storeImport?.At is not { } at)
        {
            return null;
        }
        MarkupEntry? lastImport = null;
        foreach (var entry in entries.Where(e => e.Kind == MarkupEntry.ImportKind && e.Actor == MarkupEntry.Agent))
        {
            if (TimeOf(entry.Detail("imported_at")) == at)
            {
                return null;
            }
            lastImport = entry;
        }
        if (lastImport is not null && TimeOf(lastImport.Timestamp) is { } written
            && (at <= written || (lastImport.Detail("imported_at") is null && at - written < SameImportSlack)))
        {
            return null;
        }
        return storeImport;
    }

    private static DateTime? TimeOf(string? text) =>
        DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var when)
            ? when
            : null;

    private static string Describe(
        int edits, int format1Edits, int otherFormEdits, int otherFormBeforeImport, int scripts, int analyses, int unsaved, int unsavedSinceCopy, int savedSinceCopy, int lost, int saveUnknown, int beforeImport, bool replayCutOff, int replayed, bool fresh,
        int damaged, int quarantined, PersistStore.ImportProvenance? unrecorded, CopyOf? copy)
    {
        var note = new StringBuilder("markup_history lists what is on record for this binary.");
        if (copy is { AsImported: true })
        {
            note.Append(" This program is a copy of '").Append(copy.ParentId)
                .Append("' as its import left it: the counts are of that program's project, and none of the edits, script runs or analyses counted are in this copy.");
        }
        else if (copy is { Snapshot: true })
        {
            note.Append(" This program is a copy of its project as last saved, ")
                .Append(copy.HeldByAnotherProcess switch
                {
                    true => "which another process holds open",
                    false => "which no process held open as it was taken",
                    null => "taken where this server could not tell whether another process held it open",
                })
                .Append(": the counts are of that project, and the copy holds the edits, script runs and analyses a save reached before it was taken.");
        }
        else if (copy is not null)
        {
            note.Append(" This program is a copy of '").Append(copy.ParentId)
                .Append("' as its project was last saved: the counts are of that project, and the copy holds the edits, script runs and analyses a save reached before it was taken.");
        }
        if (unrecorded is not null)
        {
            note.Append(" This project was imported at ").Append(unrecorded.At?.ToString("o", CultureInfo.InvariantCulture))
                .Append(" by ").Append(unrecorded.Client ?? "a client that gave no name")
                .Append(", which wrote no line here: it was made without the markup on record from before then.");
        }
        if (edits > format1Edits)
        {
            note.Append(format1Edits > 0 ? " Each v:2 edit says what it replaced" : " Each edit says what it replaced");
            note.Append(", and a define_function the function it took its body from, if any.");
        }
        if (format1Edits > 0)
        {
            note.Append(" A v:1 row's comment or bookmark names no slot or category, and a v:1 bookmark with no old replaced none or one with no note.");
        }
        if (fresh)
        {
            note.Append(" This project was imported after all of it, so none of that markup is in it: the journal is what is left, and replay_markup puts it back")
                .Append(otherFormEdits > 0 ? ", but for the edits in another form." : ".");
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
        if (otherFormEdits > 0)
        {
            Count(note, "Edits in a form this version does not write, 0.7.0's or a shape no tool of it writes, which replay_markup names by a row and never applies", otherFormEdits);
            if (otherFormBeforeImport > 0)
            {
                Count(note, "Of those, the ones from before the last import, which are not in this project", otherFormBeforeImport);
            }
        }
        if (replayed > 0)
        {
            Count(note, "Edits replay_markup wrote into this project", replayed);
        }
        if (savedSinceCopy > 0 && copy is { AsImported: false })
        {
            Count(note, "Edits, script runs and analyses saved after this copy was taken, which it does not hold", savedSinceCopy);
            note.Append(copy.Snapshot
                ? " For a newer copy, close_program this and open_program with snapshot:true again."
                : " open_program with separateCopy:true takes a newer one.");
        }
        // Unsaved with nobody holding the project, an edit is in no process: this server's own session would have been
        // returned in place of a copy. One made since is in the process that opened the project after the copy was taken.
        var gone = copy is { Snapshot: true, HeldByAnotherProcess: false } ? unsaved - unsavedSinceCopy : 0;
        if (gone > 0)
        {
            Count(note, "Edits with no save after them, which this copy does not hold: no process held the project as the copy was taken, so they are gone", gone);
        }
        if (unsaved > gone)
        {
            Count(
                note,
                copy is null
                    ? "Edits with no save after them, gone unless list_programs shows unsaved_changes on this program"
                    : !copy.Snapshot
                        ? $"Edits with no save after them, which this copy does not hold: they are alive only while list_programs shows unsaved_changes on '{copy.ParentId}'"
                        : copy.HeldByAnotherProcess == true
                            ? $"Edits with no save after them, which this copy does not hold: they are alive only in the process that holds the project, while list_programs there shows unsaved_changes on '{copy.ParentId}'"
                            : $"Edits with no save after them, which this copy does not hold: they are alive only in a process that holds the project, if one does, while list_programs there shows unsaved_changes on '{copy.ParentId}'",
                unsaved - gone);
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
