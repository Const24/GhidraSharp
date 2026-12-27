using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>The order the MCP project's folders stand in (D291), read from its sources: each uses only what stands below it.</summary>
public sealed partial class LayeringTests
{
    private const string Project = "Const24.GhidraSharp.Mcp";

    // The highest first. The files in no folder stand below them all, and Program.cs, which wires them, above.
    private const string Folders = "Tools|Session|Markup|Payload";

    private static readonly string[] HighestFirst = Folders.Split('|');

    [Fact]
    public void Each_folder_uses_only_what_stands_below_it()
    {
        var root = ProjectFolder();

        var named = Sources(root)
            .Where(source => source != "Program.cs")
            .SelectMany(source => FoldersNamedIn(File.ReadAllText(Path.Combine(root, source)))
                .Select(name => (Site: $"{source}:{name.Line}", From: FolderOf(source), To: name.Folder)))
            .Where(use => use.To != use.From)
            .ToList();

        // A folder the order does not list is one the reading does not know, so a new one gets its place first.
        Assert.Equal(
            HighestFirst.Order(StringComparer.Ordinal),
            Directory.EnumerateDirectories(root).Select(folder => Path.GetFileName(folder)).Except(["bin", "obj"]).Order(StringComparer.Ordinal));
        Assert.Empty(named
            .Where(use => PlaceInOrder(use.To) <= PlaceInOrder(use.From))
            .Select(use => $"{use.Site} names {use.To}/, which does not stand below {(use.From is { } folder ? folder + "/" : "the files in no folder")}"));
        // A scan that read nothing would pass the line above for ever, so it has to find the three it knows.
        Assert.Contains(named, use => use is { From: "Tools", To: "Session" });
        Assert.Contains(named, use => use is { From: "Session", To: "Markup" });
        Assert.Contains(named, use => use is { From: "Markup", To: "Payload" });

        static int PlaceInOrder(string? folder) => folder is null ? HighestFirst.Length : Array.IndexOf(HighestFirst, folder);
    }

    // What the reading above rests on. With no folder named, a file could use a type in another namespace than its folder's, one
    // of a folder opened for every file at once, and one that a type of Program.cs, which names them all, gives out. And a folder
    // behind another name for the project's namespace is not seen.
    [Fact]
    public void Every_type_stands_in_the_namespace_of_its_folder()
    {
        var root = ProjectFolder();
        var code = Sources(root).ToDictionary(source => source, source => WithoutComments(File.ReadAllText(Path.Combine(root, source))));

        Assert.Empty(code
            .Where(file => file.Key != "Program.cs")
            .Select(file => (Source: file.Key, Declared: string.Join(", ", NamespaceLine().Matches(file.Value).Select(m => m.Groups["name"].Value))))
            .Where(file => file.Declared != string.Join('.', [Project, .. file.Source.Split('/')[..^1]]))
            .Select(file => $"{file.Source} declares {(file.Declared.Length == 0 ? "no namespace" : file.Declared)}"));
        Assert.Empty(TypeDeclaration().Matches(code["Program.cs"]).Select(m => $"Program.cs declares a type: {m.Value}"));
        Assert.Empty(code
            .SelectMany(file => GlobalUsing().Matches(file.Value).Where(m => FoldersNamedIn(m.Value).Any()).Concat(AnotherName().Matches(file.Value))
                .Select(m => $"{file.Key} hides which folder it uses: {m.Value}")));
        // Any: MSBuild writes a namespace in more ways than a reading of one can know.
        Assert.DoesNotContain(
            XDocument.Load(Path.Combine(root, "GhidraSharp.Mcp.csproj")).Descendants(),
            item => item.Name.LocalName.Equals("Using", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("using Const24.GhidraSharp.Mcp.Tools;", "Tools")]
    [InlineData("using static Const24.GhidraSharp.Mcp.Tools.GraphTools;", "Tools")]
    [InlineData("using Verbs = Const24.GhidraSharp.Mcp.Tools;", "Tools")]
    [InlineData("global using Const24.GhidraSharp.Mcp.Tools;", "Tools")]
    [InlineData("using global::Const24.GhidraSharp.Mcp.Tools;", "Tools")]
    [InlineData("using Verbs =\n    Const24.GhidraSharp.Mcp.Tools;", "Tools", 2)]
    [InlineData("using @Verbs = @Const24.@GhidraSharp.@Mcp.@Tools;", "Tools")]
    [InlineData("        var seen = Tools.GraphTools.Fingerprint(client, function);", "Tools")]
    [InlineData("        var seen = Mcp.Tools.GraphTools.Fingerprint(client, function);", "Tools")]
    [InlineData("        var seen = @Const24.@GhidraSharp.@Mcp.@Tools.@GraphTools.Fingerprint(client, function);", "Tools")]
    [InlineData("        var seen = Tools\n            .GraphTools.Fingerprint(client, function);", "Tools")]
    [InlineData("        var seen = Tools.\n            GraphTools.Fingerprint(client, function);", "Tools")]
    [InlineData("        var seen = Const24.\n            GhidraSharp\n            .Mcp\n            .Tools.GraphTools.Fingerprint(client, function);", "Tools", 4)]
    [InlineData("        return key[..Tools.GraphTools.Shortest];", "Tools")]
    [InlineData("        // The key is hashed.\n        Tools.GraphTools.Fingerprint(client, function);", "Tools", 2)]
    [InlineData("""        return mark == '"' ? "//" : Tools.GraphTools.Note;""", "Tools")]
    [InlineData("    private readonly global::Const24.GhidraSharp.Mcp.Session.ProgramSession _session;", "Session")]
    [InlineData("""    /// <summary>What <see cref="Session.ProgramSession"/> holds.</summary>""", "Session")]
    [InlineData("        await lease.Session.Client.SaveAsync(ct);", null)]
    [InlineData("        await lease.\n            Session.Client.SaveAsync(ct);", null)]
    [InlineData("using System.Text;", null)]
    [InlineData("    // The Tools an agent calls, and the Session. Markup is read later.", null)]
    [InlineData("    // It goes with the Session.\n    private int _held;", null)]
    public void The_reading_sees_a_folder_however_it_is_named(string text, string? folder, int line = 1) =>
        Assert.Equal(folder is null ? [] : [(folder, line)], FoldersNamedIn(text));

    private static string ProjectFolder()
    {
        Prerequisite.Require(RepoLayout.Root is not null, "not run from the repo");
        return Path.Combine(RepoLayout.Root!, "src", "GhidraSharp.Mcp");
    }

    // Each source by its path in the project, with a slash between its folders.
    private static List<string> Sources(string root) =>
        [.. Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories)
            .Select(path => Path.GetRelativePath(root, path).Replace('\\', '/'))
            .Where(source => FolderOf(source) is not ("bin" or "obj"))];

    private static string? FolderOf(string source) => source.Split('/') is [var folder, _, ..] ? folder : null;

    private static IEnumerable<(string Folder, int Line)> FoldersNamedIn(string text)
    {
        var code = WithoutComments(text);
        return FolderName().Matches(code).Select(m => m.Groups["folder"]).Select(name => (name.Value, 1 + code.AsSpan(0, name.Index).Count('\n')));
    }

    // A sentence can end with a folder's name, or before one, and its full stop reads as a member's dot. So a comment is
    // blank, but for the crefs in it, which the compiler resolves, and every name keeps its place.
    private static string WithoutComments(string text) =>
        LiteralOrComment().Replace(text, m => m.Value[0] == '/' ? CrefOrCharacter().Replace(m.Value, part => part.Length > 1 ? part.Value : " ") : m.Value);

    [GeneratedRegex("""
        "(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)'|//.*
        """)]
    private static partial Regex LiteralOrComment();

    [GeneratedRegex("""
        cref="[^"]*"|.
        """)]
    private static partial Regex CrefOrCharacter();

    [GeneratedRegex(@"^\s*namespace\s+(?<name>[\w.]+)", RegexOptions.Multiline)]
    private static partial Regex NamespaceLine();

    [GeneratedRegex(@"(?<![\w.@])(?:class|struct|record|interface|enum|delegate)\s+@?\w+")]
    private static partial Regex TypeDeclaration();

    [GeneratedRegex(@"\bglobal\s+using\s[^;]*;")]
    private static partial Regex GlobalUsing();

    private const string Dot = @"\s*\.\s*";

    // As much of a folder's full name as a line in this project has to give.
    private const string Above = $@"(?:(?:(?:@?Const24{Dot})?@?GhidraSharp{Dot})?@?Mcp{Dot})?";

    private const string Alias = @"@?\w+\s*=\s*";

    private const string Root = @"(?:global\s*::\s*)?";

    [GeneratedRegex($@"\busing\s+{Alias}{Root}(?:@?Const24|(?:@?Const24{Dot})?@?GhidraSharp|(?:(?:@?Const24{Dot})?@?GhidraSharp{Dot})?@?Mcp)\s*;")]
    private static partial Regex AnotherName();

    // A directive that opens the folder's namespace, or the folder before a type, in code or in a cref. A member of the
    // folder's name stands behind one dot, and what stands behind two is the end of a range.
    [GeneratedRegex(
        $@"\busing\s+(?:{Alias})?{Root}{Above}@?(?<folder>{Folders})\s*;" +
        $@"|(?<![\w@]|(?<!\.)\.\s*){Above}@?(?<folder>{Folders}){Dot}@?\w")]
    private static partial Regex FolderName();
}
