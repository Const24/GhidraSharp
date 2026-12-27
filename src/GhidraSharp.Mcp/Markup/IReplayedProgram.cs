namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>What a replay takes of the program it plays a journal over: the journal stands under the sessions, so it names none (D291).</summary>
internal interface IReplayedProgram
{
    /// <summary>The client of the server that holds the program. The caller keeps the program resident for as long as the replay runs.</summary>
    GhidraClient Client { get; }

    /// <summary>The content sha256 the program was imported from.</summary>
    string Sha256 { get; }

    /// <summary>What names the program's journal.</summary>
    string StoreKey { get; }

    /// <summary>Its image base when it was opened, as the server prints it.</summary>
    string? ImageBase { get; }

    /// <summary>Whether it is open for writing. The journal's account of what a program holds is of that one alone (D286).</summary>
    bool Writable { get; }

    /// <summary>Edits landed in the program with no save after them. A replay says so before it disposes of its pass, which can throw.</summary>
    void NoteEdit(int edits);
}
