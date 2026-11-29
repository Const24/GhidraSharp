using System.Security.Cryptography;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>
/// Whole byte ranges that never pass through a reply: two compared in place, and one written to a file (D-B2-3). Both walk in
/// chunks from the address the server gives after each, since a count added to an address is wrong where addresses count words.
/// </summary>
internal static class ByteRanges
{
    /// <summary>The difference runs a compare names; past it the reply says there are more and still counts their bytes.</summary>
    internal const int MaxRuns = 64;

    private const int ChunkBytes = 1 << 20;

    internal static async Task<object> CompareAsync(
        GhidraClient client, string address, GhidraClient other, string otherAddress, long length, CancellationToken ct)
    {
        // As the server spells each, so the two ends of a run read as its start does, and a text that is no address fails here.
        var from = (await client.DescribeAddressAsync(address, ct).ConfigureAwait(false)).Address;
        var otherFrom = (await other.DescribeAddressAsync(otherAddress, ct).ConfigureAwait(false)).Address;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var otherHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        List<Run> runs = [];
        long compared = 0;
        long differing = 0;
        var more = false;
        string? ended = null;
        var at = from;
        var otherAt = otherFrom;
        while (compared < length)
        {
            var want = (int)Math.Min(length - compared, ChunkBytes);
            var mine = await ReadOrEndAsync(client, at, want, first: compared == 0, ct).ConfigureAwait(false);
            var theirs = await ReadOrEndAsync(other, otherAt, want, first: compared == 0, ct).ConfigureAwait(false);
            var count = Math.Min(mine.Bytes.Length, theirs.Bytes.Length);
            hash.AppendData(mine.Bytes, 0, count);
            otherHash.AppendData(theirs.Bytes, 0, count);
            for (var i = 0; i < count; i++)
            {
                if (mine.Bytes[i] == theirs.Bytes[i])
                {
                    continue;
                }
                var start = i;
                while (i < count && mine.Bytes[i] != theirs.Bytes[i])
                {
                    i++;
                }
                differing += i - start;
                if (runs.Count > 0 && runs[^1].Offset + runs[^1].Length == compared + start)
                {
                    runs[^1].Length += i - start;
                }
                else if (runs.Count == MaxRuns)
                {
                    more = true;
                }
                else
                {
                    runs.Add(new Run
                    {
                        Offset = compared + start,
                        Address = await AddressAfterAsync(client, at!, start, ct).ConfigureAwait(false),
                        OtherAddress = await AddressAfterAsync(other, otherAt!, start, ct).ConfigureAwait(false),
                        Length = i - start,
                    });
                }
            }
            compared += count;
            if (count < want)
            {
                ended = (mine.Bytes.Length < want, theirs.Bytes.Length < want) switch
                {
                    (true, true) when mine.Bytes.Length == theirs.Bytes.Length => "both ranges",
                    (true, _) when mine.Bytes.Length <= theirs.Bytes.Length => $"the range at {from}",
                    _ => $"the range at {otherFrom}",
                };
                break;
            }
            at = mine.NextAddress;
            otherAt = theirs.NextAddress;
        }
        return new
        {
            // Of the whole range asked for: a compare memory cut short found no difference so far, which is not equal.
            equal = differing > 0 ? false : compared == length ? true : (bool?)null,
            address = from,
            other_address = otherFrom,
            length = compared,
            requested_length = length,
            stopped_by = ended is null ? null : "end_of_memory",
            sha256 = Convert.ToHexStringLower(hash.GetHashAndReset()),
            other_sha256 = Convert.ToHexStringLower(otherHash.GetHashAndReset()),
            differing_bytes = differing,
            differences = runs.Select(r => new { offset = r.Offset, address = r.Address, other_address = r.OtherAddress, length = r.Length }).ToList(),
            more_differences = more,
            notice = ended is null
                ? null
                : $"readable memory ended in {ended} after {compared} of {length} bytes, at a block's end: equal, the hashes and the " +
                  "differences speak for those bytes alone. memory_map lists the blocks.",
        };
    }

    /// <summary>
    /// Writes <paramref name="length"/> bytes from <paramref name="address"/> to a file named by the range under
    /// <paramref name="folder"/>, fewer where memory ends, and answers what it wrote.
    /// </summary>
    internal static async Task<object> ToFileAsync(GhidraClient client, string folder, string address, int length, CancellationToken ct)
    {
        var from = (await client.DescribeAddressAsync(address, ct).ConfigureAwait(false)).Address;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var temp = Path.Combine(folder, $"bytes.{Guid.NewGuid():N}.partial");
        long written = 0;
        var next = from;
        try
        {
            var file = File.Create(temp);
            await using (file.ConfigureAwait(false))
            {
                while (written < length)
                {
                    var want = (int)Math.Min(length - written, ChunkBytes);
                    var read = await ReadOrEndAsync(client, next, want, first: written == 0, ct).ConfigureAwait(false);
                    await file.WriteAsync(read.Bytes, ct).ConfigureAwait(false);
                    hash.AppendData(read.Bytes);
                    written += read.Bytes.Length;
                    next = read.NextAddress;
                    if (read.Bytes.Length < want)
                    {
                        break;
                    }
                }
            }
            // By the range it holds, so two callers reading two ranges write two files, and one range read twice is one file
            // with the same bytes. An address can hold a colon, which a file name cannot.
            var path = Path.Combine(folder, ExportFiles.FileName($"bytes_{from}_{written}.bin"));
            var sha256 = Convert.ToHexStringLower(hash.GetHashAndReset());
            try
            {
                File.Move(temp, path, overwrite: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // A file another process holds open is not replaced on Windows, and the tool this range was handed to holds it.
                // The range read again is the same bytes, so a file that holds them already is the answer.
                if (!await HoldsAsync(path, sha256, ct).ConfigureAwait(false))
                {
                    throw new McpException(
                        $"{path} could not be replaced: {e.Message} A file another process holds open cannot be, and this one does " +
                        "not hold the bytes the range has now. Close it there and call again; this call left nothing beside it.",
                        e);
                }
            }
            return new
            {
                address = from,
                length = written,
                requested_length = length,
                stopped_by = written < length ? "end_of_memory" : null,
                next_address = next,
                sha256,
                path,
                notice = written < length ? $"readable memory ended after {written} bytes, and the file holds those." : null,
            };
        }
        finally
        {
            File.Delete(temp);
        }
    }

    private static async Task<bool> HoldsAsync(string path, string sha256, CancellationToken ct)
    {
        try
        {
            var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            await using (file.ConfigureAwait(false))
            {
                return Convert.ToHexStringLower(await SHA256.HashDataAsync(file, ct).ConfigureAwait(false)) == sha256;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    // Past the first chunk a refused read is memory that ended at the chunk's edge, as a short one is memory that ended inside it.
    private static async Task<MemoryRead> ReadOrEndAsync(GhidraClient client, string? at, int count, bool first, CancellationToken ct)
    {
        if (at is null)
        {
            return new MemoryRead { Bytes = [], NextAddress = null };
        }
        try
        {
            return await client.ReadMemoryAsync(at, count, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (!first && e is not (GhidraServerDiedException or GhidraServerTooOldException))
        {
            return new MemoryRead { Bytes = [], NextAddress = null };
        }
    }

    // From the server: a number added to an address lands elsewhere where addresses count words.
    private static async Task<string> AddressAfterAsync(GhidraClient client, string at, int bytes, CancellationToken ct) =>
        bytes == 0 ? at : (await client.ReadMemoryAsync(at, bytes, ct).ConfigureAwait(false)).NextAddress!;

    private sealed class Run
    {
        public required long Offset { get; init; }

        public required string Address { get; init; }

        public required string OtherAddress { get; init; }

        public required long Length { get; set; }
    }
}
