using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class NavigationTools
{
    private const int MaxStringScan = 16384;
    internal const int MaxReadBytes = 8192;

    // Dump and hex together stay under Truncate.SoftCapChars up to about 5,600 bytes, and this is the size a caller
    // copying bytes exactly is likely to ask for (D63).
    private const int MaxHexBytes = 4096;

    [McpServerTool(Name = "read_string", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Read text at an address and return it DECODED. Use this — not read_bytes — whenever what you " +
        "want is a string (an embedded key, a path, a format marker): reading hex back into characters " +
        "by eye drops bytes silently, and everything built on the result is then wrong.")]
    public static async Task<object> ReadString(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Address of the first byte (hex).")] string address,
        [Description("Text encoding, named as find_bytes takes it: " + TextEncodings.Spellings + "."),
            AllowedValues(TextEncodings.Ascii, TextEncodings.Utf8, TextEncodings.Utf16Le, TextEncodings.Utf16Be)]
        string encoding = TextEncodings.Ascii,
        [Description("How many bytes to scan for a terminator, at most 16384.")] int maxBytes = 1024,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ReadStringOf(lease.Session.Client, address, encoding, maxBytes, ct).ConfigureAwait(false);
    }

    internal static async Task<object> ReadStringOf(
        GhidraClient client, string address, string encoding, int maxBytes, CancellationToken ct)
    {
        var (text, unitSize) = ResolveEncoding(encoding);
        var scan = Math.Clamp(maxBytes, 1, MaxStringScan);

        var bytes = await client.ReadBytesAsync(address, scan, ct).ConfigureAwait(false);
        var end = TerminatorIndex(bytes, unitSize);
        // Not end < bytes.Length: a read stopping mid-character leaves end short of the bytes with no
        // terminator among them.
        var terminated = end + unitSize <= bytes.Length;
        var stoppedBy = terminated ? null : bytes.Length < scan ? "end_of_memory" : "scan_limit";
        if (stoppedBy == "scan_limit")
        {
            end = WholeCharacterEnd(bytes, end, text);
        }

        // Asked again for just what it keeps, which can be short of what it read. Only at the ceiling, as below it
        // a larger maxBytes is the way on.
        var nextAddress = stoppedBy == "scan_limit" && scan == MaxStringScan
            ? (await client.ReadMemoryAsync(address, end, ct).ConfigureAwait(false)).NextAddress
            : null;

        return new
        {
            address,
            encoding = TextEncodings.Canonical(encoding),
            text = text.GetString(bytes, 0, end),
            byte_length = end,
            terminated,
            stopped_by = stoppedBy,
            next_address = nextAddress,
            notice = stoppedBy switch
            {
                null => null,
                "end_of_memory" => $"readable memory ended after {bytes.Length} bytes with no terminator",
                _ when scan < MaxStringScan =>
                    $"no terminator within {scan} bytes; the value may go on, so re-read with a larger maxBytes, up to {MaxStringScan}",
                _ => $"no terminator within {scan} bytes, the most one read scans; the value may go on, so read on from next_address",
            },
        };
    }

    // Encodings whose code unit is two bytes need a two-byte terminator on an even boundary.
    internal static (System.Text.Encoding Encoding, int UnitSize) ResolveEncoding(string encoding) =>
        TextEncodings.Canonical(encoding) switch
        {
            TextEncodings.Ascii => (System.Text.Encoding.ASCII, 1),
            TextEncodings.Utf8 => (System.Text.Encoding.UTF8, 1),
            TextEncodings.Utf16Le => (System.Text.Encoding.Unicode, 2),
            TextEncodings.Utf16Be => (System.Text.Encoding.BigEndianUnicode, 2),
            _ => throw new McpException($"unknown encoding '{encoding}'; use {TextEncodings.Spellings}"),
        };

    internal static int TerminatorIndex(byte[] bytes, int unitSize)
    {
        for (var i = 0; i + unitSize <= bytes.Length; i += unitSize)
        {
            var zero = true;
            for (var b = 0; b < unitSize; b++)
            {
                if (bytes[i + b] != 0)
                {
                    zero = false;
                    break;
                }
            }
            if (zero)
            {
                return i;
            }
        }
        return bytes.Length - (bytes.Length % unitSize);
    }

    // Where the last whole character before end stops. A scan cut inside one decodes to U+FFFD, here and
    // again at the start of the next read, and neither reply says so. Bytes that are not text stay as they are.
    private static int WholeCharacterEnd(byte[] bytes, int end, System.Text.Encoding encoding)
    {
        if (encoding.CodePage == System.Text.Encoding.UTF8.CodePage)
        {
            for (var back = 1; back <= Math.Min(3, end); back++)
            {
                var b = bytes[end - back];
                if (b is >= 0x80 and < 0xC0)
                {
                    continue;
                }
                var length = b switch { >= 0xC2 and < 0xE0 => 2, >= 0xE0 and < 0xF0 => 3, >= 0xF0 and <= 0xF4 => 4, _ => 1 };
                return length > back ? end - back : end;
            }
            return end;
        }

        var bigEndian = encoding.CodePage == System.Text.Encoding.BigEndianUnicode.CodePage;
        if ((bigEndian || encoding.CodePage == System.Text.Encoding.Unicode.CodePage) && end >= 2)
        {
            var highByte = bigEndian ? bytes[end - 2] : bytes[end - 1];
            return highByte is >= 0xD8 and <= 0xDB ? end - 2 : end;
        }
        return end;
    }

    [McpServerTool(Name = "read_bytes", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Read raw program memory as a classic hexdump: offset, hex, and the decoded-text column. " +
        "Read text out of the text column — never transcribe it from the hex yourself. hex gives the same " +
        "bytes as one unbroken string, for copying them exactly, and is left out above 4096 bytes, with " +
        "hex_omitted true. A read gives at most 8192 bytes, and stopped_by says why it came back short of " +
        "requested_length: length_ceiling, or end_of_memory at a block boundary. next_address is where the bytes " +
        "after these start: read on from there, as adding length to address is wrong where addresses count words.")]
    public static async Task<object> ReadBytes(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Start address (hex).")] string address,
        [Description("Number of bytes to read, at most 8192.")] int length = 256,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ReadBytesOf(lease.Session.Client, address, length, ct).ConfigureAwait(false);
    }

    internal static async Task<object> ReadBytesOf(GhidraClient client, string address, int length, CancellationToken ct)
    {
        var asked = Math.Clamp(length, 1, MaxReadBytes);
        var read = await client.ReadMemoryAsync(address, asked, ct).ConfigureAwait(false);
        var bytes = read.Bytes;
        var stoppedBy = bytes.Length < asked ? "end_of_memory" : asked < length ? "length_ceiling" : null;
        var hexFits = bytes.Length <= MaxHexBytes;
        var stopNotice = stoppedBy switch
        {
            "end_of_memory" => $"readable memory ended after {bytes.Length} bytes.",
            "length_ceiling" => $"one read gives at most {MaxReadBytes} bytes; read on from next_address.",
            _ => null,
        };
        var hexNotice = hexFits
            ? null
            : $"hex is left out above {MaxHexBytes} bytes, since dump holds the same bytes; read at most {MaxHexBytes} at a time to copy them as one unbroken string.";
        return new
        {
            address,
            length = bytes.Length,
            requested_length = length,
            stopped_by = stoppedBy,
            next_address = read.NextAddress,
            dump = HexDump(bytes),
            hex = hexFits ? Convert.ToHexString(bytes) : null,
            hex_omitted = hexFits ? (bool?)null : true,
            notice = stopNotice is null || hexNotice is null ? stopNotice ?? hexNotice : stopNotice + " " + hexNotice,
        };
    }

    /// <summary>
    /// The canonical 16-bytes-per-line dump, hex beside decoded text. The text column is the point:
    /// without it the only way to get characters out of a byte range is to transcribe hex by eye,
    /// which silently drops bytes — and a key read one byte short looks exactly like a real key.
    /// </summary>
    internal static string HexDump(byte[] bytes)
    {
        var sb = new System.Text.StringBuilder();
        for (var offset = 0; offset < bytes.Length; offset += 16)
        {
            var run = Math.Min(16, bytes.Length - offset);
            sb.Append(offset.ToString("x8", System.Globalization.CultureInfo.InvariantCulture)).Append("  ");
            for (var i = 0; i < 16; i++)
            {
                sb.Append(i < run ? bytes[offset + i].ToString("x2", System.Globalization.CultureInfo.InvariantCulture) : "  ");
                sb.Append(i == 7 ? "  " : " ");
            }
            sb.Append(' ').Append('|');
            for (var i = 0; i < run; i++)
            {
                var b = bytes[offset + i];
                sb.Append(b is >= 0x20 and < 0x7f ? (char)b : '.');
            }
            sb.Append('|').Append('\n');
        }
        return sb.ToString();
    }
}
