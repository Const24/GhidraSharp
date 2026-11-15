namespace Const24.GhidraSharp.Tests;

/// <summary>
/// A file of a few bytes and its hash, for a test that hands a batch one binary on a scripted server: the batch hashes
/// the file again after the import, so the path has to lead to bytes and the stem has to be their hash.
/// </summary>
internal sealed class HashedBinary : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("ghs_binary_").FullName;

    public HashedBinary()
    {
        Path = System.IO.Path.Combine(_directory, "image.bin");
        File.WriteAllBytes(Path, [1, 2, 3, 4]);
        Sha256 = AnalysisStore.Sha256OfFile(Path);
    }

    public string Path { get; }

    public string Sha256 { get; }

    public void Dispose() => Directory.Delete(_directory, recursive: true);
}
