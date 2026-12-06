using System.Security.Cryptography;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>
/// Whole byte ranges that never pass through a reply: two compared in place, and one written to a file (D180, D196). Both
/// walk in chunks from the address the server gives after each, since a count added to an address is wrong where addresses
/// count words.
/// </summary>
internal static class ByteRanges
{
    /// <summary>The difference runs a compare names; past it the reply says there are more and still counts their bytes.</summary>
    internal const int MaxRuns = 64;

    /// <summary>What a compare of one place with itself is refused with, before a session is touched and after the server spelled both.</summary>
    internal const string ComparesWithItself =
        "that compares a range with itself: give otherProgramId for the same place in another program, otherAddress for " +
        "another place in this one, or both";

    private const int ChunkBytes = 1 << 20;

    internal static async Task<object> CompareAsync(
        GhidraClient client, string address, GhidraClient other, string otherAddress, long length, CancellationToken ct)
    {
        // As the server spells each, so the two ends of a run read as its start does, and a text that is no address fails here.
        var from = (await client.DescribeAddressAsync(address, ct).ConfigureAwait(false)).Address;
        var otherFrom = (await other.DescribeAddressAsync(otherAddress, ct).ConfigureAwait(false)).Address;
        if (ReferenceEquals(client, other) && from == otherFrom)
        {
            // Two spellings of one address, 1000 and 0x1000, which only the server's spelling shows to be one.
            throw new McpException(ComparesWithItself);
        }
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
            var mine = await ReadOrEndAsync(client, at, want, compared == 0 ? "the first range" : null, ct).ConfigureAwait(false);
            var theirs = await ReadOrEndAsync(other, otherAt, want, compared == 0 ? "the other range" : null, ct).ConfigureAwait(false);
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
                // By its role, as two programs compared at one address have two ranges of one name.
                ended = (mine.Bytes.Length < want, theirs.Bytes.Length < want) switch
                {
                    (true, true) when mine.Bytes.Length == theirs.Bytes.Length => "both",
                    (true, _) when mine.Bytes.Length <= theirs.Bytes.Length => "first",
                    _ => "other",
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
            ended_in = ended,
            sha256 = Convert.ToHexStringLower(hash.GetHashAndReset()),
            other_sha256 = Convert.ToHexStringLower(otherHash.GetHashAndReset()),
            differing_bytes = differing,
            differences = runs.Select(r => new { offset = r.Offset, address = r.Address, other_address = r.OtherAddress, length = r.Length }).ToList(),
            more_differences = more,
            notice = ended is null
                ? null
                : $"readable memory ended in {Side(ended, from, otherFrom)} after {compared} of {length} bytes, at a block's end: equal, the hashes and the " +
                  "differences speak for those bytes alone. memory_map lists the blocks.",
        };
    }

    private static string Side(string ended, string from, string otherFrom) => ended switch
    {
        "first" => $"the first range (programId's, at {from})",
        "other" => $"the other range (otherProgramId's, at {otherFrom})",
        _ => "both ranges",
    };

    /// <summary>
    /// The SHA-256 of a range whose first bytes are <paramref name="head"/> and whose rest starts at <paramref name="next"/>,
    /// up to <paramref name="more"/> bytes of it, and how many bytes the hash covers: fewer than asked where memory ends.
    /// </summary>
    internal static async Task<(string Sha256, long Length)> HashOnAsync(GhidraClient client, byte[] head, string? next, long more, CancellationToken ct)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(head);
        long read = 0;
        while (read < more)
        {
            var want = (int)Math.Min(more - read, ChunkBytes);
            var chunk = await ReadOrEndAsync(client, next, want, starting: null, ct).ConfigureAwait(false);
            hash.AppendData(chunk.Bytes);
            read += chunk.Bytes.Length;
            next = chunk.NextAddress;
            if (chunk.Bytes.Length < want)
            {
                break;
            }
        }
        return (Convert.ToHexStringLower(hash.GetHashAndReset()), head.Length + read);
    }

    /// <summary>
    /// Writes <paramref name="length"/> bytes from <paramref name="address"/>, fewer where memory ends, to a file of this
    /// call's own in <paramref name="folder"/>, named by the range it holds and the time, and answers what it wrote.
    /// </summary>
    internal static async Task<object> ToFileAsync(GhidraClient client, ExportFiles.Folder folder, string address, int length, CancellationToken ct)
    {
        var from = (await client.DescribeAddressAsync(address, ct).ConfigureAwait(false)).Address;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var temp = folder.TempFor("bytes");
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
                    var read = await ReadOrEndAsync(client, next, want, written == 0 ? "the range" : null, ct).ConfigureAwait(false);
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
            // By the range it holds, which a caller finds it by, and by the time as every export is: one range read twice is
            // two files, and neither changes under the tool it was handed to. An address can hold a colon, which a file name
            // cannot.
            var placed = folder.Place(ExportFiles.FileName($"bytes_{from}_{written}"), [(temp, ".bin")]);
            return new
            {
                address = from,
                length = written,
                requested_length = length,
                stopped_by = written < length ? "end_of_memory" : null,
                next_address = next,
                sha256 = Convert.ToHexStringLower(hash.GetHashAndReset()),
                path = placed.Paths[0],
                written_at = placed.AtUtc,
                older_exports_removed = placed.OlderRemoved,
                notice = written < length ? $"readable memory ended after {written} bytes, and the file holds those." : null,
            };
        }
        finally
        {
            File.Delete(temp);
        }
    }

    // Past the first chunk a refused read is memory that ended at the chunk's edge, as a short one is memory that ended inside it.
    // At the first chunk it is a start with no bytes, which starting names: a range of nothing is no answer, and the server's
    // words alone do not say where to look.
    private static async Task<MemoryRead> ReadOrEndAsync(GhidraClient client, string? at, int count, string? starting, CancellationToken ct)
    {
        if (at is null)
        {
            return new MemoryRead { Bytes = [], NextAddress = null };
        }
        try
        {
            return await client.ReadMemoryAsync(at, count, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not (GhidraServerDiedException or GhidraServerTooOldException))
        {
            if (starting is null)
            {
                return new MemoryRead { Bytes = [], NextAddress = null };
            }
            throw new McpException(
                $"{starting} starts at {at}, which holds no bytes to read: it is in no memory block, or in one with no bytes. " +
                $"memory_map lists the blocks. The server said: {e.Message}",
                e);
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
