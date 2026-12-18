using System.IO.Compression;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// The jar a start writes its classpath into: a manifest java reads as UTF-8 and as URLs, so a path keeps every
/// character there and the command line carries only the jar's own name.
/// </summary>
public sealed class LaunchJarTests
{
    // A Latin-1 letter, two CJK characters and a space: no ANSI code page writes them all.
    private const string Odd = "t\u00f6\u00f6l \u5de5\u5177";
    private const string OddEncoded = "t%C3%B6%C3%B6l%20%E5%B7%A5%E5%85%B7";

    [Fact]
    public void A_path_is_written_as_the_file_URL_java_makes_of_it_every_byte_outside_ASCII_encoded()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "the paths here are Windows paths");

        Assert.Equal($"file:///C:/Users/{OddEncoded}/lib/a%23b%25.jar", LaunchJar.FileUrl($@"C:\Users\{Odd}\lib\a#b%.jar"));
        // A share keeps both slashes of its name after the empty host, as java.io.File.toURI writes one.
        Assert.Equal("file:////server/share/lib/a.jar", LaunchJar.FileUrl(@"\\server\share\lib\a.jar"));
        Assert.Equal("file:///C:/long/a.jar", LaunchJar.FileUrl(@"\\?\C:\long\a.jar"));
        Assert.Equal("file:////server/share/a.jar", LaunchJar.FileUrl(@"\\?\UNC\server\share\a.jar"));
    }

    // Java loads classes from an entry that ends in a slash as from a folder, and opens any other as a jar.
    [Fact]
    public void A_folder_ends_in_a_slash_and_a_file_does_not()
    {
        var root = Directory.CreateTempSubdirectory("ghs_launchjar_").FullName;
        try
        {
            var classes = Directory.CreateDirectory(Path.Combine(root, "classes")).FullName;
            var jar = Path.Combine(root, "a.jar");
            File.WriteAllText(jar, "");

            Assert.EndsWith("/classes/", LaunchJar.FileUrl(classes), StringComparison.Ordinal);
            Assert.EndsWith("/classes/", LaunchJar.FileUrl(classes + Path.DirectorySeparatorChar), StringComparison.Ordinal);
            Assert.EndsWith("/a.jar", LaunchJar.FileUrl(jar), StringComparison.Ordinal);
            Assert.StartsWith("file:///", LaunchJar.FileUrl(jar), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    // The manifest format: a line holds 72 bytes, a line that goes on starts with one space, and java joins them.
    [Fact]
    public void The_manifest_is_plain_ASCII_in_lines_of_72_bytes_that_join_into_the_classpath()
    {
        var entries = Enumerable.Range(0, 40).Select(i => Path.Combine(Path.GetTempPath(), Odd, $"lib-{i}", "some-library.jar")).ToList();

        var manifest = LaunchJar.For(entries).Manifest;

        Assert.True(manifest.All(char.IsAscii));
        var lines = manifest.Split("\r\n");
        Assert.Equal("Manifest-Version: 1.0", lines[0]);
        Assert.Equal(["", ""], lines[^2..]);
        Assert.All(lines, line => Assert.InRange(line.Length, 0, 72));
        Assert.All(lines[2..^2], line => Assert.StartsWith(" ", line, StringComparison.Ordinal));
        var joined = lines[1] + string.Concat(lines[2..^2].Select(line => line[1..]));
        Assert.Equal("Class-Path: " + string.Join(' ', entries.Select(LaunchJar.FileUrl)), joined);
    }

    [Fact]
    public void One_classpath_is_one_file_name_and_another_classpath_another()
    {
        var a = Path.Combine(Path.GetTempPath(), "a.jar");
        var b = Path.Combine(Path.GetTempPath(), "b.jar");

        var name = LaunchJar.For([a, b]).FileName;

        Assert.Matches("^[0-9a-f]{16}\\.jar$", name);
        Assert.Equal(name, LaunchJar.For([a, b]).FileName);
        Assert.NotEqual(name, LaunchJar.For([b, a]).FileName);
    }

    [Fact]
    public void The_jar_holds_the_manifest_and_nothing_else_and_a_second_write_leaves_the_first()
    {
        var folder = Path.Combine(Directory.CreateTempSubdirectory("ghs_launchjar_").FullName, Odd, "launch");
        try
        {
            var jar = LaunchJar.For([Path.Combine(Path.GetTempPath(), Odd, "a.jar")]);

            Assert.Equal(folder, jar.WriteTo(folder));
            var path = Path.Combine(folder, jar.FileName);
            var written = File.GetLastWriteTimeUtc(path);
            using (var zip = ZipFile.OpenRead(path))
            {
                var entry = Assert.Single(zip.Entries);
                Assert.Equal("META-INF/MANIFEST.MF", entry.FullName);
                using var reader = new StreamReader(entry.Open());
                Assert.Equal(jar.Manifest, reader.ReadToEnd());
            }

            // A file a running java may hold open is never written again, and a start that finds it touches its time, as one in
            // use that no start removes for its age.
            File.SetCreationTimeUtc(path, written.AddDays(-8));
            File.SetLastWriteTimeUtc(path, written.AddDays(-8));
            jar.WriteTo(folder);
            Assert.Equal(written.AddDays(-8), File.GetCreationTimeUtc(path));
            Assert.True(File.GetLastWriteTimeUtc(path) >= written, $"last written at {File.GetLastWriteTimeUtc(path):O}");
            Assert.Equal([path], Directory.GetFiles(folder));
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(Path.GetDirectoryName(folder))!, recursive: true);
        }
    }

    // The name is the hash of what the jar holds, and java takes whatever file has that name as its classpath: a jar
    // cut short, and a whole one that names other jars, are each replaced by the one the name stands for.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_file_found_under_the_jar_s_name_that_holds_another_thing_is_written_again(bool aWholeJar)
    {
        var folder = Directory.CreateTempSubdirectory("ghs_launchjar_").FullName;
        try
        {
            var jar = LaunchJar.For([Path.Combine(Path.GetTempPath(), "a.jar")]);
            var path = Path.Combine(folder, jar.FileName);
            if (aWholeJar)
            {
                var other = LaunchJar.For([Path.Combine(Path.GetTempPath(), "other.jar")]);
                other.WriteTo(folder);
                File.Move(Path.Combine(folder, other.FileName), path);
            }
            else
            {
                jar.WriteTo(folder);
                File.WriteAllBytes(path, File.ReadAllBytes(path)[..40]);
            }

            jar.WriteTo(folder);

            using var zip = ZipFile.OpenRead(path);
            using var reader = new StreamReader(Assert.Single(zip.Entries).Open());
            Assert.Equal(jar.Manifest, reader.ReadToEnd());
            Assert.Equal([path], Directory.GetFiles(folder));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    // Another start's rename, or a scanner, holds the jar for a moment as a start of the same classpath reads it. A read
    // that let no writer beside it took the jar for missing, wrote it again, failed the move onto the held file and refused
    // the start: the jar is read beside a handle that writes, and one that lets nobody read is waited for.
    [Theory]
    [InlineData(FileShare.Read)]
    [InlineData(FileShare.None)]
    public async Task A_jar_another_process_holds_for_a_moment_is_read_and_not_refused(FileShare holderShares)
    {
        var folder = Directory.CreateTempSubdirectory("ghs_launchjar_").FullName;
        try
        {
            string[] classPath = [Path.Combine(Path.GetTempPath(), "a.jar")];
            LaunchJar.For(classPath).WriteTo(folder);
            var path = Path.Combine(folder, LaunchJar.For(classPath).FileName);
            var bytes = await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken);
            var holder = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, holderShares);
            var released = Task.Run(async () =>
            {
                await Task.Delay(TimeSpan.FromMilliseconds(300), CancellationToken.None);
                await holder.DisposeAsync();
            }, CancellationToken.None);

            var failure = Record.Exception(() => LaunchJar.For(classPath).WriteTo(folder));
            await released;

            Assert.Null(failure);
            Assert.Equal(bytes, await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
            Assert.Equal([path], Directory.GetFiles(folder));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    // The wait is short: a jar held past it refuses the start with what kept it, as a folder that cannot be written does.
    [Fact]
    public void A_jar_held_past_the_wait_is_refused_with_what_held_it_once_the_wait_is_out()
    {
        var folder = Directory.CreateTempSubdirectory("ghs_launchjar_").FullName;
        try
        {
            string[] classPath = [Path.Combine(Path.GetTempPath(), "a.jar")];
            LaunchJar.For(classPath).WriteTo(folder);
            var path = Path.Combine(folder, LaunchJar.For(classPath).FileName);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            Exception? failure;
            using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                failure = Record.Exception(() => LaunchJar.For(classPath).WriteTo(folder, TimeSpan.FromMilliseconds(400)));
            }

            Assert.True(clock.Elapsed >= TimeSpan.FromMilliseconds(400), $"refused after {clock.Elapsed}: {failure}");
            var refused = Assert.IsAssignableFrom<IOException>(failure);
            Assert.Contains(path, refused.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Equal([path], Directory.GetFiles(folder));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
