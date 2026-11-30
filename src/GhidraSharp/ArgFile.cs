using System.Runtime.InteropServices;
using System.Text;

namespace Const24.GhidraSharp;

/// <summary>
/// A java <c>@argfile</c> read here and not by java, which reads one through the ANSI code page of Windows: the
/// classpath it names goes into a <see cref="LaunchJar"/>, and what else it holds onto the command line (B-D-1).
/// </summary>
internal static class ArgFile
{
    /// <param name="ClassPath">The classpath's entries by their full paths, a wildcard entry as the jars it stands for;
    /// <c>null</c> when the file names no classpath.</param>
    /// <param name="Before">The arguments before the classpath, as a command line takes them.</param>
    /// <param name="After">The arguments after it: the main class among them.</param>
    internal sealed record Contents(IReadOnlyList<string>? ClassPath, IReadOnlyList<string> Before, IReadOnlyList<string> After);

    public static Contents Read(string path)
    {
        var tokens = Tokens(Decode(File.ReadAllBytes(path)));
        var before = new List<string>();
        var after = new List<string>();
        string? classPath = null;
        var mainClassSeen = false;
        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            const string joined = "--class-path=";
            // Java takes the last classpath it is given.
            if (token is "-cp" or "-classpath" or "--class-path" && i + 1 < tokens.Count)
            {
                classPath = tokens[++i];
            }
            else if (token.StartsWith(joined, StringComparison.Ordinal))
            {
                classPath = token[joined.Length..];
            }
            else
            {
                // Java opens no @file named inside a file. On its command line it opens one that stands before the main
                // class, the first argument that is no option, and reads @@name there as the name.
                (classPath is null ? before : after).Add(!mainClassSeen && token.StartsWith('@') ? "@" + token : token);
                mainClassSeen |= !token.StartsWith('-');
            }
        }
        return new Contents(classPath is null ? null : [.. Entries(classPath)], before, after);
    }

    // An entry is read as java reads it: against the folder this process runs in, an empty one as that folder, and one
    // whose name is * as every jar of its folder.
    private static IEnumerable<string> Entries(string classPath)
    {
        foreach (var entry in classPath.Split(Path.PathSeparator))
        {
            if (Path.GetFileName(entry) == "*")
            {
                var folder = Path.GetFullPath(entry.Length == 1 ? "." : entry[..^1]);
                if (Directory.Exists(folder))
                {
                    foreach (var jar in Directory.GetFiles(folder).Where(f => f.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)))
                    {
                        yield return jar;
                    }
                }
            }
            else
            {
                yield return Path.GetFullPath(entry.Length == 0 ? "." : entry);
            }
        }
    }

    // UTF-8, which is what the Gradle tasks write. Bytes that are not UTF-8 are read as java would have read them,
    // through the ANSI code page, so a file written by hand for java itself keeps its meaning.
    private static string Decode(byte[] bytes)
    {
        try
        {
            return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes).TrimStart('\uFEFF');
        }
        catch (DecoderFallbackException)
        {
            var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            try
            {
                return Marshal.PtrToStringAnsi(pinned.AddrOfPinnedObject(), bytes.Length);
            }
            finally
            {
                pinned.Free();
            }
        }
    }

    /// <summary>
    /// The arguments of an argfile's text, as the java launcher parts one: its own steps, taken one for one, since what
    /// a file meant to java is what it has to mean here. White space parts arguments, quotes of either kind keep
    /// spaces, and inside quotes a backslash escapes the next character, n, r, t and f as the controls they name, a
    /// line's end as a join with the next line less its leading white space. A line's end closes an open quote. A #
    /// outside quotes runs a comment to the line's end wherever it stands, and takes the unquoted text before it on
    /// its line along. Measured against JDK 25 (<c>ArgFileTests</c>).
    /// </summary>
    internal static List<string> Tokens(string text)
    {
        var tokens = new List<string>();
        // The quoted and escaped pieces of the argument being read; the piece being read runs from 'anchor'.
        var parts = new StringBuilder();
        var hasParts = false;
        var state = State.FindNext;
        var quote = '\0';
        var anchor = 0;
        for (var i = 0; i < text.Length; i++)
        {
            if (state is State.FindNext or State.SkipLeadingWhiteSpace)
            {
                while (i < text.Length && text[i] is ' ' or '\n' or '\r' or '\t' or '\f')
                {
                    i++;
                }
                if (i == text.Length)
                {
                    break;
                }
                state = state == State.FindNext ? State.InToken : State.InQuote;
                anchor = i;
            }
            var c = text[i];
            if (state == State.InEscape)
            {
                if (c is '\n' or '\r')
                {
                    state = State.SkipLeadingWhiteSpace;
                }
                else
                {
                    Add(c switch { 'n' => "\n", 'r' => "\r", 't' => "\t", 'f' => "\f", _ => c.ToString() });
                    state = State.InQuote;
                }
                anchor = i + 1;
                continue;
            }
            if (state == State.InComment)
            {
                while (i < text.Length && text[i] is not ('\n' or '\r'))
                {
                    i++;
                }
                anchor = i + 1;
                state = State.FindNext;
                continue;
            }

            switch (c)
            {
                case ' ' or '\t' or '\f' when state == State.InQuote:
                    break;
                case ' ' or '\t' or '\f' or '\n' or '\r':
                    Add(text[anchor..i]);
                    tokens.Add(parts.ToString());
                    parts.Clear();
                    hasParts = false;
                    state = State.FindNext;
                    break;
                case '#' when state != State.InQuote:
                    state = State.InComment;
                    anchor = i + 1;
                    break;
                case '\\' when state == State.InQuote:
                    Add(text[anchor..i]);
                    state = State.InEscape;
                    anchor = i + 1;
                    break;
                case '"' or '\'' when state != State.InQuote || quote == c:
                    if (anchor != i)
                    {
                        Add(text[anchor..i]);
                    }
                    anchor = i + 1;
                    if (state == State.InToken)
                    {
                        quote = c;
                        state = State.InQuote;
                    }
                    else
                    {
                        state = State.InToken;
                    }
                    break;
                default:
                    break;
            }
        }
        // What the text ends in the middle of: an argument only if it holds something, so a last "" is none.
        if (state is State.InToken or State.InQuote)
        {
            if (anchor < text.Length)
            {
                Add(text[anchor..]);
            }
            if (hasParts)
            {
                tokens.Add(parts.ToString());
            }
        }
        return tokens;

        void Add(string part)
        {
            parts.Append(part);
            hasParts = true;
        }
    }

    private enum State
    {
        FindNext,
        InComment,
        InQuote,
        InEscape,
        SkipLeadingWhiteSpace,
        InToken,
    }
}
