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
            .SelectMany(source => File.ReadLines(Path.Combine(root, source))
                .SelectMany((line, i) => FoldersNamedIn(line).Select(folder => (Site: $"{source}:{i + 1}", From: FolderOf(source), To: folder))))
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

    // What the reading above rests on. A type in another namespace than its folder's would be used with no folder named, and
    // so would a folder opened for every file at once; and one behind another name for the project's namespace is not seen.
    [Fact]
    public void Every_type_stands_in_the_namespace_of_its_folder()
    {
        var root = ProjectFolder();
        var sources = Sources(root);

        Assert.Empty(sources
            .Where(source => source != "Program.cs")
            .Select(source => (Source: source, Declared: string.Join(", ", NamespaceLine().Matches(File.ReadAllText(Path.Combine(root, source))).Select(m => m.Groups["name"].Value))))
            .Where(file => file.Declared != string.Join('.', [Project, .. file.Source.Split('/')[..^1]]))
            .Select(file => $"{file.Source} declares {(file.Declared.Length == 0 ? "no namespace" : file.Declared)}"));
        Assert.Empty(sources
            .SelectMany(source => File.ReadLines(Path.Combine(root, source))
                .Where(line => (line.TrimStart().StartsWith("global using ", StringComparison.Ordinal) && FoldersNamedIn(line).Any()) || AnotherName().IsMatch(line))
                .Select(line => $"{source} hides which folder it uses: {line}")));
        Assert.DoesNotContain(
            XDocument.Load(Path.Combine(root, "GhidraSharp.Mcp.csproj")).Descendants("Using"),
            item => item.Attribute("Include")?.Value.StartsWith(Project, StringComparison.Ordinal) == true);
    }

    [Theory]
    [InlineData("using Const24.GhidraSharp.Mcp.Tools;", "Tools")]
    [InlineData("using static Const24.GhidraSharp.Mcp.Tools.GraphTools;", "Tools")]
    [InlineData("using Verbs = Const24.GhidraSharp.Mcp.Tools;", "Tools")]
    [InlineData("global using Const24.GhidraSharp.Mcp.Tools;", "Tools")]
    [InlineData("        var seen = Tools.GraphTools.Fingerprint(client, function);", "Tools")]
    [InlineData("        var seen = Mcp.Tools.GraphTools.Fingerprint(client, function);", "Tools")]
    [InlineData("    private readonly global::Const24.GhidraSharp.Mcp.Session.ProgramSession _session;", "Session")]
    [InlineData("""    /// <summary>What <see cref="Session.ProgramSession"/> holds.</summary>""", "Session")]
    [InlineData("        await lease.Session.Client.SaveAsync(ct);", null)]
    [InlineData("using System.Text;", null)]
    [InlineData("    // The Tools an agent calls, and the Session. Markup is read later.", null)]
    public void The_reading_sees_a_folder_however_it_is_named(string line, string? folder) =>
        Assert.Equal(folder is null ? [] : [folder], FoldersNamedIn(line));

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

    private static IEnumerable<string> FoldersNamedIn(string line) => FolderName().Matches(line).Select(m => m.Groups["folder"].Value);

    [GeneratedRegex(@"^namespace\s+(?<name>[\w.]+)", RegexOptions.Multiline)]
    private static partial Regex NamespaceLine();

    [GeneratedRegex(@"\busing\s+\w+\s*=\s*(?:global::)?(?:Const24|(?:Const24\.)?GhidraSharp|(?:(?:Const24\.)?GhidraSharp\.)?Mcp)\s*;")]
    private static partial Regex AnotherName();

    // As much of the full name as a line in this project has to give.
    private const string Above = @"(?:(?:(?:Const24\.)?GhidraSharp\.)?Mcp\.)?";

    // A directive that opens the folder's namespace, or the folder before a type, in code or in a cref. A member of the
    // folder's name stands behind a dot.
    [GeneratedRegex(
        $@"^\s*(?:global\s+)?using\s+(?:\w+\s*=\s*)?(?:global::)?{Above}(?<folder>{Folders})\s*;" +
        $@"|(?<![\w.]){Above}(?<folder>{Folders})\.\w")]
    private static partial Regex FolderName();
}
