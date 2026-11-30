package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import java.util.Map;
import java.util.WeakHashMap;

/**
 * The alignment a program's instructions keep, read from instructions and not from what the language declares: SuperH
 * declares 1 and decodes at odd addresses, where no SuperH instruction can start.
 */
final class InstructionAlignment {

    private static final int WIDEST = VariantDecoding.WIDEST_ALIGNMENT;

    private record Cached(long modification, InstructionAlignment alignment) {
    }

    // The walk is of every instruction, and a count over one function asks for it at each call.
    private static final Map<Program, Cached> CACHE = new WeakHashMap<>();

    private final int width;
    private final long residue;

    private InstructionAlignment(int width, long residue) {
        this.width = width;
        this.residue = residue;
    }

    /**
     * The greatest power of two, at most 16, that divides the length of every instruction of the program, and where,
     * modulo it, most of them start. Instructions in a space that counts words are left out, and are never off it. A
     * program with no instruction has the alignment its language's instructions keep under its default context.
     */
    static InstructionAlignment of(Program program) {
        synchronized (CACHE) {
            Cached cached = CACHE.get(program);
            if (cached == null || cached.modification() != program.getModificationNumber()) {
                cached = new Cached(program.getModificationNumber(), measure(program));
                CACHE.put(program, cached);
            }
            return cached.alignment();
        }
    }

    /**
     * The alignment a walk of the program's bytes under a language keeps: the program's own under its own language,
     * and under another the one that language's instructions keep, never the program's, which is of other instructions.
     * Where the processor is the same, the walk starts where the program's instructions do, modulo the alignment.
     */
    static InstructionAlignment of(Program program, Language language) {
        InstructionAlignment own = of(program);
        if (language.getLanguageID().equals(program.getLanguageID())) {
            return own;
        }
        int width = VariantDecoding.decodedWidth(language);
        boolean sameProcessor = language.getProcessor().equals(program.getLanguage().getProcessor());
        return new InstructionAlignment(width, sameProcessor ? own.residue & (width - 1) : 0);
    }

    private static InstructionAlignment measure(Program program) {
        int width = WIDEST;
        long[] starts = new long[WIDEST];
        boolean any = false;
        for (Instruction instruction : program.getListing().getInstructions(true)) {
            Address at = instruction.getMinAddress();
            if (at.getAddressSpace().getAddressableUnitSize() != 1) {
                continue;
            }
            any = true;
            while (width > 1 && instruction.getLength() % width != 0) {
                width /= 2;
            }
            if (width == 1) {
                return new InstructionAlignment(1, 0);
            }
            starts[(int) (at.getOffset() & (WIDEST - 1))]++;
        }
        if (!any) {
            // Nothing to measure, and the declared alignment is the one that admits odd addresses: a sweep of a raw
            // import that decoded nothing reported SuperH runs at them.
            return new InstructionAlignment(VariantDecoding.decodedWidth(program.getLanguage()), 0);
        }
        long[] modulo = new long[width];
        for (int i = 0; i < WIDEST; i++) {
            modulo[i % width] += starts[i];
        }
        int most = 0;
        for (int i = 1; i < width; i++) {
            if (modulo[i] > modulo[most]) {
                most = i;
            }
        }
        return new InstructionAlignment(width, most);
    }

    int width() {
        return width;
    }

    /** The first address at or above this one where an instruction of the program starts, by its alignment. */
    Address atOrAbove(Address at) throws ghidra.program.model.address.AddressOverflowException {
        long off = (residue - at.getOffset()) & (width - 1);
        return off == 0 ? at : at.addNoWrap(off);
    }

    boolean isOff(Address at) {
        return at.getAddressSpace().getAddressableUnitSize() == 1 && (at.getOffset() & (width - 1)) != residue;
    }
}
