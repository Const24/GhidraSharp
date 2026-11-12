package io.github.const24.ghidrasharp.server.engine;

import io.github.const24.ghidrasharp.server.engine.GhidraEngine.FixedFileInfo;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.PeResource;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.ResourceString;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.VersionResource;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.VersionString;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Reads a PE resource directory out of the image's own bytes, addressed by RVA. The loader's markup is made from
 * the same bytes and can be renamed or cleared since, so it is not read (decision pending: resources are read from
 * the directory in program memory, not from the loader's markup). No Ghidra type is used here: the unit tests run
 * it on images they write.
 */
final class PeResourceReader {

    /** The image, addressed by RVA. */
    interface Image {
        /** Fills {@code into} from {@code rva}; false when any of those bytes is not in the image. */
        boolean read(long rva, byte[] into);

        /** The program address of {@code rva}, as text. */
        String addressOf(long rva);
    }

    static final int RT_STRING = 6;
    static final int RT_VERSION = 16;

    // A string table block or a version resource is a few KB; a size past this is a damaged entry, not one to read.
    private static final int MAX_DECODED_BYTES = 4 << 20;
    // What one call may read from the image plus the characters it may reply with. Directories, names and data can
    // overlap, and every row repeats its type's name, so a crafted image of a megabyte can describe gigabytes of
    // reading and of reply. At three UTF-8 bytes a character the reply stays under the 256 MB message limit both
    // ends set; an image a linker wrote spends about what its directory, names and decoded resources take in the file.
    static final long REPLY_BUDGET = 32 << 20;
    private static final int DIRECTORY_HEADER = 16;
    private static final int DIRECTORY_ENTRY = 8;
    private static final int HIGH_BIT = 0x80000000;
    private static final int FIXED_FILE_INFO_SIGNATURE = 0xFEEF04BD;
    private static final int FIXED_FILE_INFO_LENGTH = 52;

    private static final Map<Integer, String> PREDEFINED = Map.ofEntries(
            Map.entry(1, "RT_CURSOR"), Map.entry(2, "RT_BITMAP"), Map.entry(3, "RT_ICON"),
            Map.entry(4, "RT_MENU"), Map.entry(5, "RT_DIALOG"), Map.entry(RT_STRING, "RT_STRING"),
            Map.entry(7, "RT_FONTDIR"), Map.entry(8, "RT_FONT"), Map.entry(9, "RT_ACCELERATOR"),
            Map.entry(10, "RT_RCDATA"), Map.entry(11, "RT_MESSAGETABLE"), Map.entry(12, "RT_GROUP_CURSOR"),
            Map.entry(14, "RT_GROUP_ICON"), Map.entry(RT_VERSION, "RT_VERSION"), Map.entry(17, "RT_DLGINCLUDE"),
            Map.entry(19, "RT_PLUGPLAY"), Map.entry(20, "RT_VXD"), Map.entry(21, "RT_ANICURSOR"),
            Map.entry(22, "RT_ANIICON"), Map.entry(23, "RT_HTML"), Map.entry(24, "RT_MANIFEST"));

    // The words a resource script and the SDK's structure use for the two types this decodes.
    private static final Map<String, Integer> ALIASES = Map.of(
            "STRINGTABLE", RT_STRING,
            "VERSIONINFO", RT_VERSION,
            "VS_VERSIONINFO", RT_VERSION,
            "VS_VERSION_INFO", RT_VERSION);

    private final Image image;
    private final long directoryRva;
    private final long budget;
    private final Set<Long> visited = new HashSet<>();
    private final Set<Long> decodedEntries = new HashSet<>();
    private long spent;

    PeResourceReader(Image image, long directoryRva) {
        this(image, directoryRva, REPLY_BUDGET);
    }

    PeResourceReader(Image image, long directoryRva, long budget) {
        this.image = image;
        this.directoryRva = directoryRva;
        this.budget = budget;
    }

    /**
     * The RVA the image's own header gives its resource directory: 0 when it names none, -1 when the headers at
     * RVA 0 cannot be read as a PE's.
     */
    static long locateDirectory(Image image) {
        byte[] dos = new byte[64];
        if (!image.read(0, dos) || dos[0] != 'M' || dos[1] != 'Z') {
            return -1;
        }
        long nt = Integer.toUnsignedLong(i32(dos, 0x3C));
        byte[] head = new byte[26];
        if (!image.read(nt, head) || head[0] != 'P' || head[1] != 'E' || head[2] != 0 || head[3] != 0) {
            return -1;
        }
        // The optional header follows the 4-byte signature and the 20-byte file header; PE32+ widens four fields.
        long optional = nt + 24;
        long directories = optional + (u16(head, 24) == 0x20B ? 112 : 96);
        byte[] count = new byte[4];
        byte[] resource = new byte[8];
        if (!image.read(directories - 4, count) || !image.read(directories + 2 * 8, resource)) {
            return -1;
        }
        return Integer.toUnsignedLong(i32(count, 0)) > 2 ? Integer.toUnsignedLong(i32(resource, 0)) : 0;
    }

    /** The predefined name of a numbered type, or empty. */
    static String typeName(int typeId) {
        return PREDEFINED.getOrDefault(typeId, "");
    }

    /**
     * Every resource whose type and id match the filters, in directory order.
     *
     * @throws IllegalStateException the root of the directory is not in the image, or reading the resources that
     *     match and replying with them would pass the budget of one call.
     */
    List<PeResource> read(String typeFilter, String idFilter) {
        Key wantedType = Key.parse(typeFilter, true);
        Key wantedId = Key.parse(idFilter, false);
        List<PeResource> out = new ArrayList<>();
        visited.clear();
        decodedEntries.clear();
        spent = 0;
        List<Entry> types = entries(0);
        if (types == null) {
            throw new IllegalStateException("the resource directory at " + image.addressOf(directoryRva)
                    + " is not in program memory");
        }
        Entry none = new Entry(0, null, 0, false);
        for (Entry type : types) {
            if (!wantedType.matches(type)) {
                continue;
            }
            List<Entry> resources = children(type);
            if (resources == null) {
                keep(out, unreadable(type, none, none, "the directory of its type is not in program memory"));
                continue;
            }
            for (Entry resource : resources) {
                if (!wantedId.matches(resource)) {
                    continue;
                }
                List<Entry> languages = children(resource);
                if (languages == null) {
                    keep(out, unreadable(type, resource, none,
                            "the directory of its languages is not in program memory"));
                    continue;
                }
                for (Entry language : languages) {
                    keep(out, resource(type, resource, language));
                }
            }
        }
        return out;
    }

    private void keep(List<PeResource> out, PeResource row) {
        spend(characters(row));
        out.add(row);
    }

    private boolean readImage(long rva, byte[] into) {
        spend(into.length);
        return image.read(rva, into);
    }

    private void spend(long amount) {
        spent += amount;
        if (spent > budget) {
            throw new IllegalStateException("reading the resources that match and replying with them takes more than "
                    + budget + " bytes, past what one call may; ask for one type, or one type and id");
        }
    }

    // The row's characters, and a few for each number and message around them.
    private static long characters(PeResource row) {
        long count = 32 + row.typeName().length() + row.name().length() + row.address().length() + row.error().length();
        for (ResourceString string : row.strings()) {
            count += 8 + string.text().length() + string.address().length();
        }
        VersionResource version = row.version();
        if (version != null) {
            count += 64 + 16L * version.translations().size();
            for (VersionString string : version.strings()) {
                count += 8 + string.table().length() + string.key().length() + string.value().length();
            }
        }
        return count;
    }

    // A level that holds a data entry where a directory belongs is read as if the levels below it were 0. Null when
    // the directory it leads to cannot be read.
    private List<Entry> children(Entry parent) {
        return parent.isDirectory() ? entries(parent.target()) : List.of(new Entry(0, null, parent.target(), false));
    }

    private static PeResource unreadable(Entry type, Entry resource, Entry language, String error) {
        return new PeResource(type.id(), type.name() != null ? type.name() : typeName(type.id()), resource.id(),
                resource.name() != null ? resource.name() : "", language.id(), "", 0, 0, error, List.of(), null);
    }

    // Null when the directory itself cannot be read. A directory reached a second time reads as empty: in a damaged
    // image whose entries all lead to one directory, each level would otherwise multiply the work by its count.
    private List<Entry> entries(long offset) {
        if (!visited.add(offset)) {
            return List.of();
        }
        byte[] header = new byte[DIRECTORY_HEADER];
        if (!readImage(directoryRva + offset, header)) {
            return null;
        }
        int count = u16(header, 12) + u16(header, 14);
        byte[] table = new byte[count * DIRECTORY_ENTRY];
        if (!readImage(directoryRva + offset + DIRECTORY_HEADER, table)) {
            return null;
        }
        List<Entry> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int nameField = i32(table, i * DIRECTORY_ENTRY);
            int dataField = i32(table, i * DIRECTORY_ENTRY + 4);
            String name = (nameField & HIGH_BIT) != 0 ? nameAt(nameField & ~HIGH_BIT) : null;
            int id = name == null ? nameField & 0xFFFF : 0;
            out.add(new Entry(id, name, dataField & ~HIGH_BIT, (dataField & HIGH_BIT) != 0));
        }
        return out;
    }

    private String nameAt(long offset) {
        byte[] length = new byte[2];
        if (!readImage(directoryRva + offset, length)) {
            return "";
        }
        byte[] text = new byte[u16(length, 0) * 2];
        return readImage(directoryRva + offset + 2, text) ? new String(text, StandardCharsets.UTF_16LE) : "";
    }

    private PeResource resource(Entry type, Entry resource, Entry language) {
        if (language.isDirectory()) {
            return unreadable(type, resource, language, "a directory stands where its data entry belongs");
        }
        byte[] dataEntry = new byte[16];
        if (!readImage(directoryRva + language.target(), dataEntry)) {
            return unreadable(type, resource, language, "its data entry is not in program memory");
        }
        String typeName = type.name() != null ? type.name() : typeName(type.id());
        String resourceName = resource.name() != null ? resource.name() : "";
        long rva = Integer.toUnsignedLong(i32(dataEntry, 0));
        long size = Integer.toUnsignedLong(i32(dataEntry, 4));
        int codePage = i32(dataEntry, 8);
        String address = image.addressOf(rva);

        boolean decoded = type.name() == null && (type.id() == RT_STRING || type.id() == RT_VERSION);
        if (!decoded) {
            return new PeResource(type.id(), typeName, resource.id(), resourceName, language.id(), address, size,
                    codePage, "", List.of(), null);
        }
        // Entries a linker writes each have their own data entry; many leading to one would decode it once each.
        if (!decodedEntries.add(language.target())) {
            return new PeResource(type.id(), typeName, resource.id(), resourceName, language.id(), address, size,
                    codePage, "its data entry is the one an earlier entry leads to, and was decoded there",
                    List.of(), null);
        }
        byte[] data = size > MAX_DECODED_BYTES ? null : new byte[(int) size];
        String error;
        List<ResourceString> strings = List.of();
        VersionResource version = null;
        if (data == null) {
            error = "its size of " + size + " bytes is past what a " + typeName + " resource holds";
        } else if (!readImage(rva, data)) {
            error = "its data is not in program memory";
        } else if (type.id() == RT_STRING) {
            List<ResourceString> found = new ArrayList<>();
            error = readStrings(resource, data, rva, found);
            strings = found;
        } else {
            VersionReader reader = new VersionReader(data);
            error = reader.read();
            version = error.isEmpty() ? reader.result() : null;
        }
        return new PeResource(type.id(), typeName, resource.id(), resourceName, language.id(), address, size,
                codePage, error, strings, version);
    }

    // Sixteen counted UTF-16 strings, and a count of 0 is a string the block does not hold.
    private String readStrings(Entry block, byte[] data, long rva, List<ResourceString> out) {
        if (block.name() != null || block.id() == 0) {
            return "a string table block is numbered from 1, and this one is "
                    + (block.name() != null ? "named '" + block.name() + "'" : "0");
        }
        int first = (block.id() - 1) * 16;
        int at = 0;
        for (int i = 0; i < 16; i++) {
            if (at + 2 > data.length) {
                return "the block ends after " + i + " of its 16 strings";
            }
            int chars = u16(data, at);
            if (at + 2 + chars * 2 > data.length) {
                return "string " + (first + i) + " runs past the end of its block";
            }
            if (chars > 0) {
                out.add(new ResourceString(first + i,
                        new String(data, at + 2, chars * 2, StandardCharsets.UTF_16LE), image.addressOf(rva + at)));
            }
            at += 2 + chars * 2;
        }
        return "";
    }

    /** A directory entry: its id or name, and the offset of the directory or data entry it leads to. */
    private record Entry(int id, String name, long target, boolean isDirectory) {
    }

    /** A filter on one level: a number, a name, or nothing. */
    private record Key(Integer number, String text) {

        static Key parse(String filter, boolean type) {
            String trimmed = filter == null ? "" : filter.trim();
            if (trimmed.isEmpty()) {
                return new Key(null, null);
            }
            Integer number = parseNumber(trimmed);
            if (number == null && type) {
                String upper = trimmed.toUpperCase(Locale.ROOT);
                number = ALIASES.get(upper);
                for (var predefined : PREDEFINED.entrySet()) {
                    String name = predefined.getValue();
                    if (number == null && (name.equals(upper) || name.substring(3).equals(upper))) {
                        number = predefined.getKey();
                    }
                }
            }
            return new Key(number, trimmed);
        }

        // A named entry can be called what a predefined one is, so a filter matches either way it can read.
        boolean matches(Entry entry) {
            if (text == null) {
                return true;
            }
            return entry.name() == null
                    ? number != null && number == entry.id()
                    : entry.name().equalsIgnoreCase(text);
        }

        private static Integer parseNumber(String text) {
            try {
                return text.startsWith("0x") || text.startsWith("0X")
                        ? Integer.parseInt(text.substring(2), 16)
                        : Integer.parseInt(text);
            } catch (NumberFormatException e) {
                return null;
            }
        }
    }

    /**
     * VS_VERSIONINFO: nodes of a length, a value length, a type and a key, each padded to 32 bits, holding
     * VS_FIXEDFILEINFO at the root and StringFileInfo and VarFileInfo under it.
     */
    private static final class VersionReader {
        private final byte[] data;
        private FixedFileInfo fixed;
        private final List<VersionString> strings = new ArrayList<>();
        private final List<String> translations = new ArrayList<>();

        VersionReader(byte[] data) {
            this.data = data;
        }

        VersionResource result() {
            return new VersionResource(fixed, strings, translations);
        }

        /** Empty when the resource read through; else what stopped it. */
        String read() {
            Node root = node(0, data.length);
            if (root == null) {
                return "the version resource's first node does not fit in its " + data.length + " bytes";
            }
            if (!"VS_VERSION_INFO".equals(root.key())) {
                return "the version resource's key is '" + root.key() + "', not VS_VERSION_INFO";
            }
            if (root.valueLength() >= FIXED_FILE_INFO_LENGTH && root.valueAt() + FIXED_FILE_INFO_LENGTH <= root.end()
                    && i32(data, root.valueAt()) == FIXED_FILE_INFO_SIGNATURE) {
                int v = root.valueAt();
                fixed = new FixedFileInfo(
                        version(i32(data, v + 8), i32(data, v + 12)),
                        version(i32(data, v + 16), i32(data, v + 20)),
                        i32(data, v + 24), i32(data, v + 28), i32(data, v + 32), i32(data, v + 36),
                        i32(data, v + 40),
                        (Integer.toUnsignedLong(i32(data, v + 44)) << 32) | Integer.toUnsignedLong(i32(data, v + 48)));
            }
            for (Node child : children(root.childrenAt(), root.end())) {
                if ("StringFileInfo".equals(child.key())) {
                    for (Node table : children(child.childrenAt(), child.end())) {
                        for (Node string : children(table.childrenAt(), table.end())) {
                            strings.add(new VersionString(table.key(), string.key(), text(string.valueAt(), string.end())));
                        }
                    }
                } else if ("VarFileInfo".equals(child.key())) {
                    for (Node variable : children(child.childrenAt(), child.end())) {
                        if ("Translation".equals(variable.key())) {
                            int end = Math.min(variable.valueAt() + variable.valueLength(), variable.end());
                            for (int at = variable.valueAt(); at + 4 <= end; at += 4) {
                                translations.add(String.format(Locale.ROOT, "%04X%04X", u16(data, at), u16(data, at + 2)));
                            }
                        }
                    }
                }
            }
            return "";
        }

        // A node shorter than its header or one that runs past its parent ends the list: past it nothing is where it says.
        private List<Node> children(int from, int end) {
            List<Node> out = new ArrayList<>();
            int at = from;
            while (at + 6 <= end) {
                Node child = node(at, end);
                if (child == null) {
                    break;
                }
                out.add(child);
                at = align(child.end());
            }
            return out;
        }

        private Node node(int at, int limit) {
            if (at + 6 > limit) {
                return null;
            }
            int length = u16(data, at);
            if (length < 6 || at + length > limit) {
                return null;
            }
            int end = at + length;
            int keyEnd = at + 6;
            while (keyEnd + 2 <= end && u16(data, keyEnd) != 0) {
                keyEnd += 2;
            }
            String key = new String(data, at + 6, keyEnd - (at + 6), StandardCharsets.UTF_16LE);
            int valueAt = Math.min(align(keyEnd + 2), end);
            // The value's length counts characters in a text node and bytes in any other, and is read only where
            // bytes are meant: a text value is read up to its terminator.
            int valueLength = u16(data, at + 4) == 1 ? 0 : u16(data, at + 2);
            int childrenAt = Math.min(align(valueAt + valueLength), end);
            return new Node(key, valueAt, valueLength, childrenAt, end);
        }

        private String text(int from, int end) {
            int at = from;
            while (at + 2 <= end && u16(data, at) != 0) {
                at += 2;
            }
            return new String(data, from, at - from, StandardCharsets.UTF_16LE);
        }

        private static String version(int high, int low) {
            return (high >>> 16) + "." + (high & 0xFFFF) + "." + (low >>> 16) + "." + (low & 0xFFFF);
        }

        private static int align(int at) {
            return (at + 3) & ~3;
        }

        private record Node(String key, int valueAt, int valueLength, int childrenAt, int end) {
        }
    }

    private static int u16(byte[] b, int at) {
        return (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8;
    }

    private static int i32(byte[] b, int at) {
        return (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8 | (b[at + 2] & 0xFF) << 16 | (b[at + 3] & 0xFF) << 24;
    }
}
