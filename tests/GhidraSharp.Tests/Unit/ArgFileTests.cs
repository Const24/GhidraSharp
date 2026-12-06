using System.Text;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// An argfile as a start reads it. Java reads one through the ANSI code page of Windows, so the client reads it
/// instead, as UTF-8, takes the classpath out for the launch jar and hands java the rest.
/// </summary>
public sealed class ArgFileTests
{
    private const string Odd = "t\u00f6\u00f6l \u5de5\u5177";

    // What the java of JDK 25.0.3 made of each text, given as @file to a main class that prints its arguments: the
    // launcher's rules, its odd ones among them, since a file means here what it meant to java.
    [Theory]
    [InlineData("-cp\n\"C:/a b/x.jar;C:/c/y.jar\"\nMain\n", "-cp|C:/a b/x.jar;C:/c/y.jar|Main")]
    [InlineData("-Xmx1g\t-cp 'a b.jar'\r\nMain", "-Xmx1g|-cp|a b.jar|Main")]
    [InlineData("# a comment\n-cp a.jar # and another\nMain", "-cp|a.jar|Main")]
    [InlineData("\"C:\\\\dir\\\\a.jar\" \"tab\\there\" 'q\\'s' \"x\\y\"", "C:\\dir\\a.jar|tab\there|q's|xy")]
    [InlineData("C:\\dir\\a.jar a\\\nb", "C:\\dir\\a.jar|a\\|b")]
    [InlineData("-cp \"a.jar;\\\n      b.jar\" Main", "-cp|a.jar;b.jar|Main")]
    [InlineData("pre\"quoted part\"post 'it\"s' \"it's\"", "prequoted partpost|it\"s|it's")]
    [InlineData("a\fb \"c\fd\"", "a|b|c\fd")]
    // A line's end closes an open quote, and so does the text's.
    [InlineData("\"a\nb\" c", "a|b c")]
    [InlineData("\"a\rb\"", "a|b")]
    [InlineData("\"open quote", "open quote")]
    // An empty argument is one in the middle and none at the end.
    [InlineData("\"\" x ''", "|x")]
    [InlineData("x \"\"", "x")]
    // A # outside quotes is a comment wherever it stands, and the unquoted text before it on its line goes with it;
    // a quoted piece before it stays, and joins the next argument.
    [InlineData("x#y z\nw", "w")]
    [InlineData("-Dname=a#b\nnext", "next")]
    [InlineData("\"-Dname=a#b\"\nnext", "-Dname=a#b|next")]
    [InlineData("\"a\"#b c\nd", "ad")]
    [InlineData("  \n\t ", "")]
    public void The_text_parts_into_arguments_as_the_java_launcher_parts_it(string text, string expected) =>
        Assert.Equal(expected.Length == 0 ? [] : expected.Split('|'), ArgFile.Tokens(text));

    [Fact]
    public void The_classpath_comes_out_by_full_paths_and_the_rest_stays_in_its_order() =>
        WithFolder(folder =>
        {
            var lib = Directory.CreateDirectory(Path.Combine(folder, Odd, "lib")).FullName;
            var classes = Path.Combine(folder, Odd, "classes");
            var argFile = Path.Combine(folder, "java.args");
            File.WriteAllText(argFile,
                $"-Xss2m\n-cp\n\"{Forward(classes)}{Path.PathSeparator}{Forward(lib)}/a.jar\"\n-Dafter=1\n@before\nsome.Main\n@after\n", new UTF8Encoding(false));

            var read = ArgFile.Read(argFile);

            Assert.Equal([classes, Path.Combine(lib, "a.jar")], read.ClassPath);
            Assert.Equal(["-Xss2m"], read.Before);
            // Java opens no @file from inside a file. On its command line it opens one before the main class, where
            // @@ is the @ itself, and hands the program one after it as it is.
            Assert.Equal(["-Dafter=1", "@@before", "some.Main", "@after"], read.After);
        });

    [Theory]
    [InlineData("-classpath")]
    [InlineData("--class-path")]
    [InlineData("--class-path=")]
    public void Every_spelling_of_the_option_is_the_classpath_and_the_last_one_given_wins(string option) =>
        WithFolder(folder =>
        {
            var argFile = Path.Combine(folder, "java.args");
            var first = Path.Combine(folder, "first.jar");
            var last = Path.Combine(folder, "last.jar");
            var named = option.EndsWith('=') ? $"\"{option}{Forward(last)}\"" : $"{option} \"{Forward(last)}\"";
            File.WriteAllText(argFile, $"-cp \"{Forward(first)}\" {named} Main");

            var read = ArgFile.Read(argFile);

            Assert.Equal([last], read.ClassPath);
            Assert.Empty(read.Before);
            Assert.Equal(["Main"], read.After);
        });

    // An entry named * stands for every jar of its folder, an empty one for the folder a process runs in, and a
    // relative one is read against that folder: as java reads them, and here, where java no longer runs.
    [Fact]
    public void A_wildcard_an_empty_entry_and_a_relative_one_are_read_as_java_reads_them() =>
        WithFolder(folder =>
        {
            var lib = Directory.CreateDirectory(Path.Combine(folder, "lib")).FullName;
            foreach (var name in (string[])["a.jar", "b.JAR", "notes.txt"])
            {
                File.WriteAllText(Path.Combine(lib, name), "");
            }
            var argFile = Path.Combine(folder, "java.args");
            var separator = Path.PathSeparator;
            File.WriteAllText(argFile, $"-cp \"{Forward(lib)}/*{separator}{separator}relative/c.jar\" Main");

            var read = ArgFile.Read(argFile);

            var entries = read.ClassPath!;
            Assert.Equal([Path.Combine(lib, "a.jar"), Path.Combine(lib, "b.JAR")], entries.Take(2).Order(StringComparer.Ordinal));
            Assert.Equal([Environment.CurrentDirectory, Path.GetFullPath(Path.Combine("relative", "c.jar"))], entries.Skip(2));
        });

    [Fact]
    public void A_file_that_names_no_classpath_says_so() =>
        WithFolder(folder =>
        {
            var argFile = Path.Combine(folder, "java.args");
            File.WriteAllText(argFile, "-Xmx1g\n");

            var read = ArgFile.Read(argFile);

            Assert.Null(read.ClassPath);
            Assert.Equal(["-Xmx1g"], read.Before);
        });

    // What java itself read: a file written for it by hand, through the ANSI code page, keeps naming the same folder.
    [Fact]
    public void Bytes_that_are_not_UTF_8_are_read_through_the_ANSI_code_page_as_java_read_them()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows has an ANSI code page for java to read an argfile through");
        WithFolder(folder =>
        {
            // 0xE0 to 0xE4 alone are no UTF-8, and a letter in every single-byte code page of Windows.
            byte[] name = [0xE0, 0xE1, 0xE2, 0xE3, 0xE4];
            var argFile = Path.Combine(folder, "java.args");
            File.WriteAllBytes(argFile, [.. Encoding.ASCII.GetBytes("-cp C:/"), .. name, .. Encoding.ASCII.GetBytes("/a.jar Main")]);

            var read = ArgFile.Read(argFile);

            var entry = Assert.Single(read.ClassPath!);
            var folderName = Path.GetFileName(Path.GetDirectoryName(entry))!;
            Assert.Equal(5, folderName.Length);
            Assert.DoesNotContain('\uFFFD', folderName);
            Assert.All(folderName, c => Assert.True(c > 0x7F, folderName));
        });
    }

    [Fact]
    public void A_byte_order_mark_is_not_part_of_the_first_argument() =>
        WithFolder(folder =>
        {
            var argFile = Path.Combine(folder, "java.args");
            File.WriteAllText(argFile, "-Xmx1g", new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

            Assert.Equal(["-Xmx1g"], ArgFile.Read(argFile).Before);
        });

    private static string Forward(string path) => path.Replace('\\', '/');

    private static void WithFolder(Action<string> test)
    {
        var folder = Directory.CreateTempSubdirectory("ghs_argfile_").FullName;
        try { test(folder); }
        finally { Directory.Delete(folder, recursive: true); }
    }
}
