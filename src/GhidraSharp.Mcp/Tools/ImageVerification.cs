using System.Globalization;
using System.Security.Cryptography;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Whether a headerless import still holds its image, where the import recorded placing it.</summary>
internal static class ImageVerification
{
    private const int ChunkBytes = 1 << 20;
    private const int MaxDifferences = 32;

    public static async Task<object> VerifyAsync(ProgramSession s, CancellationToken ct)
    {
        if (!s.RawImage || s.Import is null)
        {
            return new { verdict = "not_applicable", reason = "a container placed this program, and it maps its file in pieces" };
        }
        var blocks = await s.Client.ListMemoryBlocksAsync(ct).ConfigureAwait(false);
        List<GhidraMemoryBlock> placed = [.. blocks.Where(b => b.FileBacked && b.Initialized && b.Loaded && !b.Overlay)];
        if (placed.Count == 0)
        {
            return new { verdict = "not_applicable", reason = "no block holds bytes of the file" };
        }

        var source = await OpenUnchangedSourceAsync(s, ct).ConfigureAwait(false);
        await using (source)
        {
            var walk = await WalkAsync(s.Client, placed, source, ct).ConfigureAwait(false);
            if (walk.BlockAfterGap is { } gap)
            {
                return new { verdict = "not_applicable", reason = $"block {gap} does not start where the one before it ends" };
            }

            // A raw import with no stated base stays where the raw loader put it, at 0.
            var baseMatched = Number(s.Import.BaseAddress ?? "0") == Number(placed[0].Start);
            var bytesMatched = string.Equals(walk.Sha256, s.Sha256, StringComparison.OrdinalIgnoreCase);
            return new
            {
                verdict = baseMatched && bytesMatched ? "matched" : "differs",
                base_address = new { recorded = s.Import.BaseAddress, program = placed[0].Start, matched = baseMatched },
                bytes = new
                {
                    recorded_sha256 = s.Sha256,
                    mapped_sha256 = walk.Sha256,
                    mapped_bytes = walk.MappedBytes,
                    matched = bytesMatched,
                    compared_with_source = source is not null,
                    differences = walk.Differences.Select(d => new { file_offset = d.FileOffset, address = d.Address, length = d.Length }).ToList(),
                    more_differences = walk.MoreDifferences,
                },
                entry = await EntryAsync(s, placed[0].Start, ct).ConfigureAwait(false),
            };
        }
    }

    // Ranges are only worth naming against the bytes the program was imported from.
    private static async Task<FileStream?> OpenUnchangedSourceAsync(ProgramSession s, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(s.SourcePath) || !File.Exists(s.SourcePath))
        {
            return null;
        }
        var file = File.OpenRead(s.SourcePath);
        var hash = Convert.ToHexString(await SHA256.HashDataAsync(file, ct).ConfigureAwait(false));
        if (string.Equals(hash, s.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            file.Position = 0;
            return file;
        }
        await file.DisposeAsync().ConfigureAwait(false);
        return null;
    }

    private static async Task<Walk> WalkAsync(GhidraClient client, List<GhidraMemoryBlock> placed, FileStream? source, CancellationToken ct)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var fromFile = new byte[ChunkBytes];
        List<Difference> differences = [];
        var more = false;
        long mapped = 0;
        string? next = null;
        foreach (var block in placed)
        {
            if (next is not null && !string.Equals(next, block.Start, StringComparison.Ordinal))
            {
                return new Walk("", 0, [], false, block.Name);
            }
            var at = block.Start;
            var remaining = block.Size;
            while (remaining > 0 && at is not null)
            {
                var length = (int)Math.Min(remaining, ChunkBytes);
                var read = await client.ReadMemoryAsync(at, length, ct).ConfigureAwait(false);
                hash.AppendData(read.Bytes);
                if (source is not null)
                {
                    var got = await source.ReadAtLeastAsync(fromFile.AsMemory(0, length), length, throwOnEndOfStream: false, ct).ConfigureAwait(false);
                    var compared = Math.Min(got, read.Bytes.Length);
                    more |= await CollectDifferencesAsync(client, at, mapped, read.Bytes, fromFile, compared, differences, ct).ConfigureAwait(false);
                }
                mapped += read.Bytes.Length;
                remaining -= (ulong)length;
                at = read.NextAddress;
            }
            next = at;
        }
        return new Walk(Convert.ToHexString(hash.GetHashAndReset()), mapped, differences, more, null);
    }

    // An address past the chunk's start comes from the server: a number added to one lands elsewhere where addresses count words.
    private static async Task<bool> CollectDifferencesAsync(
        GhidraClient client, string at, long chunkOffset, byte[] mapped, byte[] file, int count, List<Difference> differences, CancellationToken ct)
    {
        var i = 0;
        while (i < count)
        {
            if (mapped[i] == file[i])
            {
                i++;
                continue;
            }
            var start = i;
            while (i < count && mapped[i] != file[i])
            {
                i++;
            }
            var fileOffset = chunkOffset + start;
            if (differences.Count > 0 && differences[^1].FileOffset + differences[^1].Length == fileOffset)
            {
                differences[^1].Length += i - start;
                continue;
            }
            if (differences.Count == MaxDifferences)
            {
                return true;
            }
            var address = start == 0 ? at : (await client.ReadMemoryAsync(at, start, ct).ConfigureAwait(false)).NextAddress!;
            differences.Add(new Difference { FileOffset = fileOffset, Address = address, Length = i - start });
        }
        return false;
    }

    private static async Task<object> EntryAsync(ProgramSession s, string placedAt, CancellationToken ct)
    {
        var stated = s.Import!.EntryPoint;
        var described = await s.Client.DescribeAddressAsync(stated ?? placedAt, ct).ConfigureAwait(false);
        bool decoded;
        try
        {
            await s.Client.GetInstructionDetailAsync(described.Address, ct).ConfigureAwait(false);
            decoded = true;
        }
        catch (GhidraException)
        {
            decoded = false;
        }
        return new
        {
            address = described.Address,
            stated = stated is not null,
            decoded,
            function = Number(described.FunctionEntry) == Number(described.Address) ? described.FunctionName : null,
        };
    }

    // By the number denoted, so "0x2000", "00002000" and "ram:00002000" are the same place.
    private static ulong? Number(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            return null;
        }
        var text = address.Trim();
        text = text[(text.LastIndexOf(':') + 1)..];
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            text = text[2..];
        }
        return ulong.TryParse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var number) ? number : null;
    }

    private sealed class Difference
    {
        public required long FileOffset { get; init; }

        public required string Address { get; init; }

        public required int Length { get; set; }
    }

    private sealed record Walk(string Sha256, long MappedBytes, List<Difference> Differences, bool MoreDifferences, string? BlockAfterGap);
}
