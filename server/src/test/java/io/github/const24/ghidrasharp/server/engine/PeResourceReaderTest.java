package io.github.const24.ghidrasharp.server.engine;

import io.github.const24.ghidrasharp.server.engine.GhidraEngine.PeResource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** The resource directory read from images written here, every byte of which the test chose. */
class PeResourceReaderTest {

    private static final int DIRECTORY = 0x2000;

    @Test
    void a_string_table_block_gives_each_string_the_id_a_program_loads_it_by() {
        byte[] block = stringBlock(Map.of(1, "Ready", 15, "Done"));
        Image image = new Image(new Section().add(6, 7, 1033, block));

        List<PeResource> found = read(image, "", "");

        PeResource table = assertOne(found);
        assertEquals("RT_STRING", table.typeName());
        assertEquals(7, table.id());
        assertEquals(1033, table.language());
        assertEquals("", table.error());
        // Block 7 holds strings 96 to 111, and an empty slot is a string the block does not hold.
        assertEquals(List.of(97, 111), table.strings().stream().map(GhidraEngine.ResourceString::id).toList());
        assertEquals(List.of("Ready", "Done"), table.strings().stream().map(GhidraEngine.ResourceString::text).toList());
        // Slot 0 is an empty count of 2 bytes, so string 97's count sits right after it.
        assertEquals(image.addressOf(rvaOf(table) + 2), table.strings().get(0).address());
    }

    @Test
    void a_version_resource_gives_its_fixed_info_its_strings_and_its_translations() {
        byte[] version = versionInfo();
        Image image = new Image(new Section().add(16, 1, 1033, version));

        PeResource resource = assertOne(read(image, "", ""));

        assertEquals("", resource.error());
        var fixed = resource.version().fixed();
        assertEquals("1.2.3.4", fixed.fileVersion());
        assertEquals("5.6.7.8", fixed.productVersion());
        assertEquals(0x3F, fixed.fileFlagsMask());
        assertEquals(0x2, fixed.fileFlags());
        assertEquals(0x40004, fixed.fileOs());
        assertEquals(0x1, fixed.fileType());
        assertEquals(0x0, fixed.fileSubtype());
        assertEquals(0x0000_0001_0000_0002L, fixed.fileDate());
        assertEquals(List.of("CompanyName=Example Works", "FileDescription=Sample tool", "Comments="),
                resource.version().strings().stream().map(s -> s.key() + "=" + s.value()).toList());
        assertEquals(List.of("040904B0", "040904B0", "040904B0"),
                resource.version().strings().stream().map(GhidraEngine.VersionString::table).toList());
        assertEquals(List.of("040904B0", "04070000"), resource.version().translations());
    }

    @Test
    void a_type_is_found_by_its_number_its_predefined_name_and_a_resource_scripts_word_for_it() {
        Image image = new Image(new Section()
                .add(6, 1, 1033, stringBlock(Map.of(0, "zero")))
                .add(16, 1, 1033, versionInfo())
                .add("CONFIG", "DEFAULTS", 0, new byte[] {1, 2, 3}));

        for (String filter : List.of("16", "0x10", "RT_VERSION", "rt_version", "version", "VERSIONINFO", "VS_VERSIONINFO")) {
            assertEquals("RT_VERSION", assertOne(read(image, filter, "")).typeName(), filter);
        }
        assertEquals("RT_STRING", assertOne(read(image, "STRINGTABLE", "")).typeName());
        PeResource named = assertOne(read(image, "config", "defaults"));
        assertEquals("CONFIG", named.typeName());
        assertEquals("DEFAULTS", named.name());
        assertEquals(0, named.typeId());
        assertEquals(3, named.size());
        assertNull(named.version());
        assertEquals(3, read(image, "", "").size());
        assertTrue(read(image, "RT_ICON", "").isEmpty());
        assertTrue(read(image, "6", "2").isEmpty());
    }

    @Test
    void a_damaged_entry_says_what_it_is_and_keeps_what_it_read() {
        byte[] cut = stringBlock(Map.of(0, "kept", 15, "lost"));
        Image image = new Image(new Section()
                .add(6, 1, 1033, Arrays.copyOf(cut, cut.length - 4))
                .add(16, 1, 1033, node("NOT_VERSION", 0, new byte[0], 0))
                .addOutside(16, 2, 1033, 0x40));

        List<PeResource> found = read(image, "", "");

        assertEquals(3, found.size(), () -> "found " + found);
        PeResource strings = found.get(0);
        assertEquals("string 15 runs past the end of its block", strings.error());
        assertEquals(List.of("kept"), strings.strings().stream().map(GhidraEngine.ResourceString::text).toList());
        assertEquals("the version resource's key is 'NOT_VERSION', not VS_VERSION_INFO", found.get(1).error());
        assertNull(found.get(1).version());
        assertEquals("its data is not in program memory", found.get(2).error());
        assertEquals(2, found.get(2).id());
    }

    @Test
    void a_directory_in_place_of_a_data_entry_is_named_and_one_reached_again_reads_as_empty() {
        Image image = new Image(new Section().add(6, 1, 1033, stringBlock(Map.of(0, "x"))));
        int idsAt = image.u32(DIRECTORY + 20) & 0x7FFF_FFFF;
        int languagesAt = image.u32(DIRECTORY + idsAt + 20) & 0x7FFF_FFFF;

        // The language level leads to a directory, the root, where its data entry belongs.
        image.put32(DIRECTORY + languagesAt + 20, 0x8000_0000);
        assertEquals("a directory stands where its data entry belongs", assertOne(read(image, "", "")).error());

        // The id level leads back to the root, which was read already.
        image.put32(DIRECTORY + idsAt + 20, 0x8000_0000);
        assertTrue(read(image, "", "").isEmpty());
    }

    @Test
    void a_data_entry_that_two_entries_lead_to_is_decoded_once() {
        Image image = new Image(new Section()
                .add(6, 1, 1033, stringBlock(Map.of(0, "first")))
                .add(6, 1, 1031, stringBlock(Map.of(0, "second"))));
        int languagesAt = languagesOfFirstResource(image);
        // The second language leads to the first one's data entry.
        image.put32(DIRECTORY + languagesAt + 28, image.u32(DIRECTORY + languagesAt + 20));

        List<PeResource> found = read(image, "", "");

        assertEquals(2, found.size(), () -> "found " + found);
        assertEquals(List.of("first"), found.get(0).strings().stream().map(GhidraEngine.ResourceString::text).toList());
        PeResource repeat = found.get(1);
        assertEquals(1031, repeat.language());
        assertEquals("its data entry is the one an earlier entry leads to, and was decoded there", repeat.error());
        assertTrue(repeat.strings().isEmpty());
        assertEquals(found.get(0).address(), repeat.address());
    }

    @Test
    void a_call_that_would_read_or_reply_past_its_budget_fails_and_says_how_to_narrow() {
        // A type's name rides on every row: 600 resources under a name of 65535 characters would reply with 39 million.
        String longName = "N".repeat(65535);
        Section named = new Section();
        for (int id = 1; id <= 600; id++) {
            named.add(longName, id, 0, new byte[4]);
        }
        Image replying = new Image(named);
        assertEquals(1, read(replying, longName, "7").size());
        assertPastBudget(() -> read(replying, longName, ""));

        // Distinct data entries can each claim the same 4 MB, and nine of them read 36 MB to reply with nothing.
        Section shared = new Section().add(6, 1, 0, new byte[4 << 20]);
        for (int language = 1; language < 9; language++) {
            shared.add(6, 1, language, new byte[32]);
        }
        Image reading = new Image(shared);
        assertEquals(9, read(reading, "", "").size());
        int first = reading.u32(DIRECTORY + languagesOfFirstResource(reading) + 20);
        for (int language = 1; language < 9; language++) {
            reading.put32(DIRECTORY + first + 16 * language, reading.u32(DIRECTORY + first));
            reading.put32(DIRECTORY + first + 16 * language + 4, reading.u32(DIRECTORY + first + 4));
        }
        assertPastBudget(() -> read(reading, "", ""));
    }

    private static void assertPastBudget(Executable call) {
        var thrown = assertThrows(IllegalStateException.class, call);
        assertEquals("reading the resources that match and replying with them takes more than "
                + PeResourceReader.REPLY_BUDGET + " bytes, past what one call may; ask for one type, or one type and id",
                thrown.getMessage());
    }

    private static int languagesOfFirstResource(Image image) {
        int idsAt = image.u32(DIRECTORY + 20) & 0x7FFF_FFFF;
        return image.u32(DIRECTORY + idsAt + 20) & 0x7FFF_FFFF;
    }

    @Test
    void the_header_says_where_the_directory_is_in_both_widths() {
        assertEquals(DIRECTORY, PeResourceReader.locateDirectory(new Image(new Section()).withHeader(0x10B, 16)));
        assertEquals(DIRECTORY, PeResourceReader.locateDirectory(new Image(new Section()).withHeader(0x20B, 16)));
        // Two directories end before the resource one, and no header is the caller's cue to look elsewhere.
        assertEquals(0, PeResourceReader.locateDirectory(new Image(new Section()).withHeader(0x10B, 2)));
        assertEquals(-1, PeResourceReader.locateDirectory(new Image(new Section())));
    }

    private static List<PeResource> read(Image image, String type, String id) {
        return new PeResourceReader(image, DIRECTORY).read(type, id);
    }

    private static PeResource assertOne(List<PeResource> found) {
        assertEquals(1, found.size(), () -> "found " + found);
        return found.get(0);
    }

    private static long rvaOf(PeResource resource) {
        return Long.parseLong(resource.address(), 16) - Image.BASE;
    }

    static byte[] stringBlock(Map<Integer, String> strings) {
        var out = new ByteArrayOutputStream();
        for (int i = 0; i < 16; i++) {
            String text = strings.getOrDefault(i, "");
            put16(out, text.length());
            out.writeBytes(text.getBytes(StandardCharsets.UTF_16LE));
        }
        return out.toByteArray();
    }

    static byte[] versionInfo() {
        var fixed = new ByteArrayOutputStream();
        for (int word : new int[] {0xFEEF04BD, 0x00010000, 0x00010002, 0x00030004, 0x00050006, 0x00070008,
                0x3F, 0x2, 0x40004, 0x1, 0x0, 0x1, 0x2}) {
            put32(fixed, word);
        }
        byte[] table = node("040904B0", 1, new byte[0], 0,
                text("CompanyName", "Example Works"), text("FileDescription", "Sample tool"), text("Comments", ""));
        var translation = new ByteArrayOutputStream();
        put16(translation, 0x0409);
        put16(translation, 0x04B0);
        put16(translation, 0x0407);
        put16(translation, 0x0000);
        byte[] var = node("Translation", 0, translation.toByteArray(), 8);
        return node("VS_VERSION_INFO", 0, fixed.toByteArray(), 52,
                node("StringFileInfo", 1, new byte[0], 0, table),
                node("VarFileInfo", 1, new byte[0], 0, var));
    }

    // A text value's length counts its characters with the terminator, as the resource compiler writes it.
    private static byte[] text(String key, String value) {
        byte[] bytes = (value + "\0").getBytes(StandardCharsets.UTF_16LE);
        return node(key, 1, bytes, value.length() + 1);
    }

    private static byte[] node(String key, int type, byte[] value, int valueLength, byte[]... children) {
        var out = new ByteArrayOutputStream();
        put16(out, 0);
        put16(out, valueLength);
        put16(out, type);
        out.writeBytes((key + "\0").getBytes(StandardCharsets.UTF_16LE));
        pad(out);
        out.writeBytes(value);
        for (byte[] child : children) {
            pad(out);
            out.writeBytes(child);
        }
        byte[] bytes = out.toByteArray();
        bytes[0] = (byte) bytes.length;
        bytes[1] = (byte) (bytes.length >> 8);
        return bytes;
    }

    private static void pad(ByteArrayOutputStream out) {
        while (out.size() % 4 != 0) {
            out.write(0);
        }
    }

    private static void put16(ByteArrayOutputStream out, int value) {
        out.write(value);
        out.write(value >> 8);
    }

    private static void put32(ByteArrayOutputStream out, int value) {
        put16(out, value & 0xFFFF);
        put16(out, value >>> 16);
    }

    /** A resource directory laid out as a linker does: three levels of directories, data entries, then data. */
    static final class Section {
        private record Item(Object type, Object id, int language, byte[] data, int outsideSize) {
        }

        private final List<Item> items = new ArrayList<>();

        Section add(Object type, Object id, int language, byte[] data) {
            items.add(new Item(type, id, language, data, -1));
            return this;
        }

        /** A resource whose data entry points past the end of the image. */
        Section addOutside(Object type, Object id, int language, int size) {
            items.add(new Item(type, id, language, new byte[0], size));
            return this;
        }

        /** The section's bytes, placed at {@code rva}. */
        byte[] build(int rva) {
            Map<Object, Map<Object, List<Item>>> tree = new LinkedHashMap<>();
            for (Item item : items) {
                tree.computeIfAbsent(item.type(), k -> new LinkedHashMap<>())
                        .computeIfAbsent(item.id(), k -> new ArrayList<>()).add(item);
            }
            // Sizes first, so every offset is known before a byte is written.
            int directories = 16 + 8 * tree.size();
            for (var ids : tree.values()) {
                directories += 16 + 8 * ids.size();
                for (var languages : ids.values()) {
                    directories += 16 + 8 * languages.size();
                }
            }
            int dataEntries = directories;
            int names = dataEntries + 16 * items.size();
            List<String> nameList = new ArrayList<>();
            for (var type : tree.entrySet()) {
                addName(nameList, type.getKey());
                for (Object id : type.getValue().keySet()) {
                    addName(nameList, id);
                }
            }
            int blobs = names;
            Map<String, Integer> nameAt = new LinkedHashMap<>();
            for (String name : nameList) {
                nameAt.put(name, blobs);
                blobs += 2 + 2 * name.length();
            }
            blobs = (blobs + 3) & ~3;
            int total = blobs;
            for (Item item : items) {
                total = (total + item.data().length + 3) & ~3;
            }

            byte[] out = new byte[total];
            int nextDirectory = 16 + 8 * tree.size();
            int nextEntry = dataEntries;
            int nextBlob = blobs;
            header(out, 0, tree.size());
            int typeSlot = 16;
            for (var type : tree.entrySet()) {
                int idsAt = nextDirectory;
                nextDirectory += 16 + 8 * type.getValue().size();
                slot(out, typeSlot, type.getKey(), nameAt, idsAt, true);
                typeSlot += 8;
                header(out, idsAt, type.getValue().size());
                int idSlot = idsAt + 16;
                for (var id : type.getValue().entrySet()) {
                    int languagesAt = nextDirectory;
                    nextDirectory += 16 + 8 * id.getValue().size();
                    slot(out, idSlot, id.getKey(), nameAt, languagesAt, true);
                    idSlot += 8;
                    header(out, languagesAt, id.getValue().size());
                    int languageSlot = languagesAt + 16;
                    for (Item item : id.getValue()) {
                        slot(out, languageSlot, item.language(), nameAt, nextEntry, false);
                        languageSlot += 8;
                        boolean outside = item.outsideSize() >= 0;
                        write32(out, nextEntry, outside ? 0x7000_0000 : rva + nextBlob);
                        write32(out, nextEntry + 4, outside ? item.outsideSize() : item.data().length);
                        nextEntry += 16;
                        System.arraycopy(item.data(), 0, out, nextBlob, item.data().length);
                        nextBlob = (nextBlob + item.data().length + 3) & ~3;
                    }
                }
            }
            for (var name : nameAt.entrySet()) {
                write16(out, name.getValue(), name.getKey().length());
                byte[] text = name.getKey().getBytes(StandardCharsets.UTF_16LE);
                System.arraycopy(text, 0, out, name.getValue() + 2, text.length);
            }
            return out;
        }

        private static void addName(List<String> names, Object key) {
            if (key instanceof String name && !names.contains(name)) {
                names.add(name);
            }
        }

        private static void header(byte[] out, int at, int count) {
            write16(out, at + 14, count);  // all counted as id entries: the reader adds the two counts
        }

        private static void slot(byte[] out, int at, Object key, Map<String, Integer> nameAt, int target, boolean directory) {
            write32(out, at, key instanceof String name ? 0x8000_0000 | nameAt.get(name) : (Integer) key);
            write32(out, at + 4, directory ? 0x8000_0000 | target : target);
        }
    }

    /** An image of a header page and the section at {@link #DIRECTORY}, addressed by RVA. */
    static final class Image implements PeResourceReader.Image {
        static final long BASE = 0x400000;
        private final byte[] bytes;

        Image(Section section) {
            byte[] built = section.build(DIRECTORY);
            bytes = new byte[DIRECTORY + built.length];
            System.arraycopy(built, 0, bytes, DIRECTORY, built.length);
        }

        Image withHeader(int magic, int directoryCount) {
            bytes[0] = 'M';
            bytes[1] = 'Z';
            int nt = 0x80;
            write32(bytes, 0x3C, nt);
            bytes[nt] = 'P';
            bytes[nt + 1] = 'E';
            write16(bytes, nt + 24, magic);
            int directories = nt + 24 + (magic == 0x20B ? 112 : 96);
            write32(bytes, directories - 4, directoryCount);
            write32(bytes, directories + 16, DIRECTORY);
            return this;
        }

        int u32(int at) {
            return (bytes[at] & 0xFF) | (bytes[at + 1] & 0xFF) << 8 | (bytes[at + 2] & 0xFF) << 16 | (bytes[at + 3] & 0xFF) << 24;
        }

        void put32(int at, int value) {
            write32(bytes, at, value);
        }

        @Override
        public boolean read(long rva, byte[] into) {
            if (rva < 0 || rva + into.length > bytes.length) {
                return false;
            }
            System.arraycopy(bytes, (int) rva, into, 0, into.length);
            return true;
        }

        @Override
        public String addressOf(long rva) {
            return String.format(Locale.ROOT, "%08x", BASE + rva);
        }
    }

    private static void write16(byte[] out, int at, int value) {
        out[at] = (byte) value;
        out[at + 1] = (byte) (value >> 8);
    }

    private static void write32(byte[] out, int at, int value) {
        write16(out, at, value & 0xFFFF);
        write16(out, at + 2, value >>> 16);
    }
}
