package io.github.const24.ghidrasharp.server.engine;

import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageDescription;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.LanguageNotFoundException;
import ghidra.program.model.lang.LanguageService;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.util.DefaultLanguageService;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.VariantDecodes;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.VariantGap;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** The same bytes decoded under each language of one processor, to say what one variant decodes and another does not. */
final class VariantDecoding {

    // Every value of the first two bytes once covers a 16-bit instruction set exactly; the tail is what longer encodings read.
    static final int ENCODINGS = 65_536;
    private static final int TAIL_BYTES = 6;
    static final int WIDEST_ALIGNMENT = 16;
    // Fixed, and java.util.Random's sequence is specified, so every run and every server tries the same encodings.
    private static final long TAIL_SEED = 0x6A1D_5EEDL;
    // mnemonicOf holds, for each encoding decoded, its mnemonic's place in names; width is the greatest power of two, at
    // most 16, that divides the length of every instruction decoded, and 1 when none was.
    private record Sample(BitSet decoded, int[] mnemonicOf, List<String> names, int width) {
    }

    private static final Map<String, Sample> SAMPLES = new ConcurrentHashMap<>();

    private VariantDecoding() {
    }

    /** The other languages, not deprecated, of this one's processor, byte order and address size. */
    static List<Language> variantsOf(LanguageDescription of) throws LanguageNotFoundException {
        LanguageService service = DefaultLanguageService.getLanguageService();
        List<Language> out = new ArrayList<>();
        for (LanguageDescription d : service.getLanguageDescriptions(of.getProcessor(), of.getEndian(), of.getSize(), null)) {
            if (!d.isDeprecated() && !d.getLanguageID().equals(of.getLanguageID())) {
                out.add(service.getLanguage(d.getLanguageID()));
            }
        }
        out.sort(Comparator.comparing(l -> l.getLanguageID().getIdAsString()));
        return out;
    }

    /** What each other variant decodes, over the encodings tried, that this language decodes none of. */
    static List<VariantGap> gaps(LanguageDescription of) throws LanguageNotFoundException {
        Sample own = sample(DefaultLanguageService.getLanguageService().getLanguage(of.getLanguageID()));
        List<VariantGap> out = new ArrayList<>();
        for (Language other : variantsOf(of)) {
            Sample theirs = sample(other);
            BitSet only = (BitSet) theirs.decoded().clone();
            only.andNot(own.decoded());
            if (only.isEmpty()) {
                continue;
            }
            // Most encodings first, so that a family the variant lacks leads rather than whatever sorts first.
            Set<String> ownNames = Set.copyOf(own.names());
            Map<String, Integer> counts = new java.util.HashMap<>();
            for (int i = only.nextSetBit(0); i >= 0; i = only.nextSetBit(i + 1)) {
                String name = theirs.names().get(theirs.mnemonicOf()[i]);
                if (!ownNames.contains(name)) {
                    counts.merge(name, 1, Integer::sum);
                }
            }
            List<String> mnemonics = counts.entrySet().stream()
                    .sorted(Map.Entry.<String, Integer>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                    .map(Map.Entry::getKey)
                    .toList();
            out.add(new VariantGap(other.getLanguageID().getIdAsString(), only.cardinality(), mnemonics));
        }
        return out;
    }

    /** The languages of these ids, in the order given; an id no language has throws, in words for the caller. */
    static List<Language> named(List<String> languageIds) {
        List<Language> out = new ArrayList<>(languageIds.size());
        for (String id : languageIds) {
            try {
                out.add(DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(id.trim())));
            } catch (LanguageNotFoundException | IllegalArgumentException e) {
                throw new IllegalArgumentException("no language " + id + "; list_languages gives the ids");
            }
        }
        return out;
    }

    /**
     * How many of these places of the program each language decodes the bytes at, under its default context: a row for
     * each language named, and for each other variant of the program's language that decodes any.
     */
    static List<VariantDecodes> decodedBy(Program program, Collection<Address> places, List<Language> named)
            throws LanguageNotFoundException {
        List<byte[]> bytes = new ArrayList<>(places.size());
        List<Long> offsets = new ArrayList<>(places.size());
        for (Address place : places) {
            byte[] buffer = new byte[FlowGapCounter.PLACE_BYTES];
            int read;
            try {
                read = program.getMemory().getBytes(place, buffer);
            } catch (ghidra.program.model.mem.MemoryAccessException e) {
                continue;
            }
            bytes.add(read == buffer.length ? buffer : java.util.Arrays.copyOf(buffer, Math.max(read, 0)));
            offsets.add(place.getOffset());
        }
        Map<String, Language> tried = new LinkedHashMap<>();
        for (Language language : named) {
            tried.put(language.getLanguageID().getIdAsString(), language);
        }
        int asked = tried.size();
        if (!places.isEmpty()) {
            for (Language variant : variantsOf(program.getLanguage().getLanguageDescription())) {
                tried.putIfAbsent(variant.getLanguageID().getIdAsString(), variant);
            }
        }
        List<VariantDecodes> out = new ArrayList<>();
        int position = 0;
        for (Language other : tried.values()) {
            AddressSpace space = other.getDefaultSpace();
            DefaultContext defaults = new DefaultContext(other);
            int decoded = 0;
            for (int i = 0; i < bytes.size(); i++) {
                try {
                    Address at = space.getAddress(offsets.get(i));
                    other.parse(new ByteMemBufferImpl(at, bytes.get(i), other.isBigEndian()), defaults.at(at), false);
                    decoded++;
                } catch (Exception undecodable) {
                    // the bytes are no instruction of this language either, or the place is not in its space
                }
            }
            if (decoded > 0 || position < asked) {
                out.add(new VariantDecodes(other.getLanguageID().getIdAsString(), decoded));
            }
            position++;
        }
        out.sort(Comparator.comparingInt(VariantDecodes::flowTargets).reversed().thenComparing(VariantDecodes::languageId));
        return out;
    }

    /**
     * The alignment a language's instructions keep under its default context: the greatest power of two, at most 16,
     * that divides the length of every instruction it decodes over the encodings tried, and never less than the one it
     * declares. SuperH declares 1 and each of its instructions is 2 or 4 bytes; ARM declares 2 and reads 4 at a time
     * outside Thumb.
     */
    static int decodedWidth(Language language) {
        int declared = Integer.highestOneBit(Math.max(1, language.getInstructionAlignment()));
        return Math.min(WIDEST_ALIGNMENT, Math.max(declared, sample(language).width()));
    }

    private static Sample sample(Language language) {
        return SAMPLES.computeIfAbsent(language.getLanguageID().getIdAsString(), id -> decodeSample(language));
    }

    private static Sample decodeSample(Language language) {
        AddressSpace space = language.getDefaultSpace();
        // Away from 0, where an operand relative to the program counter would run off the bottom of the space.
        Address at = space.getAddress(Long.compareUnsigned(space.getMaxAddress().getOffset(), 0x2000) > 0 ? 0x1000 : 0);
        ProcessorContextImpl context = new DefaultContext(language).at(at);
        Random tail = new Random(TAIL_SEED);
        BitSet decoded = new BitSet(ENCODINGS);
        int[] mnemonicOf = new int[ENCODINGS];
        List<String> names = new ArrayList<>();
        Map<String, Integer> placeOf = new java.util.HashMap<>();
        byte[] encoding = new byte[2 + TAIL_BYTES];
        int width = WIDEST_ALIGNMENT;
        for (int i = 0; i < ENCODINGS; i++) {
            encoding[0] = (byte) (i >> 8);
            encoding[1] = (byte) i;
            for (int t = 2; t < encoding.length; t++) {
                encoding[t] = (byte) tail.nextInt(256);
            }
            ByteMemBufferImpl buffer = new ByteMemBufferImpl(at, encoding, language.isBigEndian());
            try {
                InstructionPrototype prototype = language.parse(buffer, context, false);
                String name = new PseudoInstruction(at, prototype, buffer, context).getMnemonicString();
                mnemonicOf[i] = placeOf.computeIfAbsent(name, n -> {
                    names.add(n);
                    return names.size() - 1;
                });
                decoded.set(i);
                while (width > 1 && prototype.getLength() % width != 0) {
                    width /= 2;
                }
            } catch (Exception undecodable) {
                // no instruction of this language encodes these bytes
            }
        }
        return new Sample(decoded, mnemonicOf, List.copyOf(names), decoded.isEmpty() ? 1 : width);
    }
}
