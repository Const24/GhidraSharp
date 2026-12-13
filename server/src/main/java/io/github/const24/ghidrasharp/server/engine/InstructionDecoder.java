package io.github.const24.ghidrasharp.server.engine;

import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoDisassemblerContext;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.InsufficientBytesException;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.LanguageNotFoundException;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.lang.UnknownContextException;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.mem.DumbMemBufferImpl;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.ContextValue;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DecodeResult;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DecodedInstruction;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Instructions decoded from a program's bytes with nothing written to it, and what its listing holds there (D127). */
final class InstructionDecoder {

    static final int DEFAULT_COUNT = 16;
    static final int MAX_COUNT = 256;
    // Longer than any instruction of a language Ghidra ships: x86's longest is 15 bytes.
    private static final int MOST_BYTES = 16;

    private InstructionDecoder() {
    }

    static DecodeResult decode(Program program, Address start, int count, String languageId, List<ContextValue> context) {
        if (count < 0 || count > MAX_COUNT) {
            return DecodeResult.failure("count " + count + " is out of range: 0 for " + DEFAULT_COUNT + ", at most " + MAX_COUNT);
        }
        Language language;
        try {
            language = languageOf(program, languageId);
        } catch (IllegalArgumentException e) {
            return DecodeResult.failure(e.getMessage());
        }
        StatedContext stated;
        try {
            stated = StatedContext.of(language, context, text -> GhidraLibraryEngine.parseAddressIn(program, text));
        } catch (IllegalArgumentException e) {
            return DecodeResult.failure(e.getMessage());
        }
        Under under = under(program, language, stated);
        Listing listing = program.getListing();
        List<DecodedInstruction> out = new ArrayList<>();
        Address at = start;
        int delaySlotsLeft = 0;
        String reason = "count";
        while (out.size() < (count == 0 ? DEFAULT_COUNT : count)) {
            MemoryBlock block = program.getMemory().getBlock(at);
            if (block == null || !block.isInitialized()) {
                reason = "no_bytes";
                break;
            }
            // A slot whose branch the walk did not read is one the listing says: a count can end a walk between a branch
            // and its slot, and the stopped_at handed back starts the next walk in it, and a walk started inside an
            // instruction of a set of two widths can fall into step at a slot.
            boolean inDelaySlot = delaySlotsLeft > 0 || under.listedInDelaySlot(at);
            Instruction decoded;
            try {
                decoded = under.decode(at, inDelaySlot);
            } catch (InsufficientBytesException | MemoryAccessException | AddressOverflowException
                     | AddressOutOfBoundsException e) {
                // Too few bytes left for an instruction, or, for another language, an offset its space does not hold.
                reason = "no_bytes";
                break;
            } catch (UnknownInstructionException | UnknownContextException e) {
                decoded = null;
            }
            if (decoded == null) {
                reason = "undecodable";
                break;
            }
            // Where the instruction is, which is not always where it was asked for: a language that keeps its instruction
            // set in an address's low bit (ARM Thumb) decodes an odd address at the even one below it. The walk goes on
            // from the address asked for, and stops at one in that form, since the bit is what keeps the next instruction
            // in the same set, in this call and in the one that takes the address it stopped at.
            Address where = at.getNewAddress(decoded.getAddress().getOffset());
            out.add(row(listing, where, decoded));
            delaySlotsLeft = delaySlotsLeft > 0 ? delaySlotsLeft - 1 : decoded.getDelaySlotDepth();
            try {
                at = at.addNoWrap(decoded.getLength());
            } catch (AddressOverflowException e) {
                // The last instruction ends the space, so no next one has an address.
                return new DecodeResult(true, "", language.getLanguageID().getIdAsString(), out, "", "no_bytes");
            }
        }
        return new DecodeResult(true, "", language.getLanguageID().getIdAsString(), out, at.toString(), reason);
    }

    /** The language of an id, or the program's own for none; an id no language has throws, in words for the caller. */
    static Language languageOf(Program program, String languageId) {
        try {
            return languageId == null || languageId.isBlank()
                    ? program.getLanguage()
                    : DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(languageId.trim()));
        } catch (LanguageNotFoundException | IllegalArgumentException e) {
            throw new IllegalArgumentException("no language " + languageId + "; list_languages gives the ids");
        }
    }

    /** How a language reads the program's bytes: its own under the context the program records, another under its defaults. */
    static Under under(Program program, Language language) {
        return under(program, language, StatedContext.of(language, List.of(), text -> null));
    }

    private static Under under(Program program, Language language, StatedContext stated) {
        return language.getLanguageID().equals(program.getLanguageID())
                ? new OwnLanguage(program, stated)
                : new OtherLanguage(program, language, stated);
    }

    /**
     * Why decoding cannot start at an address, or null when it can: the bytes there are no code a decoder can read
     * from, or the listing puts it somewhere a flow cannot begin.
     */
    static String whyNotAnEntry(Program program, Address at) {
        MemoryBlock block = program.getMemory().getBlock(at);
        if (block == null || !block.isInitialized()) {
            return "no initialized memory at " + at;
        }
        Listing listing = program.getListing();
        Instruction containing = listing.getInstructionContaining(at);
        if (containing != null && !containing.getAddress().equals(at)) {
            return at + " is inside the instruction at " + containing.getAddress();
        }
        if (listing.getDefinedDataContaining(at) != null) {
            return "defined data holds " + at + "; code does not start there";
        }
        return null;
    }

    private static DecodedInstruction row(Listing listing, Address at, Instruction decoded) {
        byte[] bytes;
        try {
            bytes = decoded.getBytes();
        } catch (MemoryAccessException e) {
            bytes = new byte[0];
        }
        return new DecodedInstruction(at.toString(), decoded.getMnemonicString(), decoded.toString(), bytes,
                decoded.getFlowType().toString(), inListing(listing, at, decoded));
    }

    private static String inListing(Listing listing, Address at, Instruction decoded) {
        Instruction there = listing.getInstructionAt(at);
        if (there != null) {
            return there.getLength() == decoded.getLength() && there.toString().equals(decoded.toString()) ? "same" : "other_instruction";
        }
        if (listing.getInstructionContaining(at) != null) {
            return "inside_instruction";
        }
        return listing.getDefinedDataContaining(at) != null ? "data" : "undefined";
    }

    interface Under {
        Instruction decode(Address at, boolean inDelaySlot) throws InsufficientBytesException, UnknownInstructionException,
                UnknownContextException, MemoryAccessException, AddressOverflowException;

        /** The instruction at an address, or null where the bytes are none this language reads there. */
        default Instruction read(Address at, boolean inDelaySlot) {
            try {
                return decode(at, inDelaySlot);
            } catch (Exception e) {
                // too few bytes, no instruction, a context it cannot decode under, or an offset its space does not hold
                return null;
            }
        }

        /** Whether the listing holds the instruction at this address as one in a delay slot, under this language. */
        boolean listedInDelaySlot(Address at);
    }

    // The program's own language reads the context the program records at each address, as its disassembler would, and
    // a value the caller states stands over the recorded one, as the low bit of a code address does.
    private static final class OwnLanguage implements Under {
        private final Program program;
        private final PseudoDisassembler decoder;
        private final StatedContext stated;

        OwnLanguage(Program program, StatedContext stated) {
            this.program = program;
            this.decoder = new PseudoDisassembler(program);
            this.stated = stated;
        }

        @Override
        public Instruction decode(Address at, boolean inDelaySlot) throws InsufficientBytesException,
                UnknownInstructionException, UnknownContextException, AddressOverflowException {
            PseudoDisassemblerContext context = new PseudoDisassemblerContext(program.getProgramContext());
            // Where the instruction is, with the low bit's own value set for the flow that starts there.
            Address there = PseudoDisassembler.setTargetContextForDisassembly(context, at);
            List<RegisterValue> held = stated.at(there);
            if (!inDelaySlot && held.isEmpty()) {
                return decoder.disassemble(at, context, false);
            }
            // PseudoDisassembler.disassemble takes a delay-slot flag and never reads it, so a slot read through it lost
            // the mark the listing gives one. And it hands the context on as a seed, which a value the program records
            // at the address stands over, so a stated value read through it lost to the recorded one. Both are parsed
            // here, with the context that call would have set and the stated values over it.
            for (RegisterValue value : held) {
                context.setValue(value.getRegister(), there, value.getUnsignedValue());
            }
            context.flowStart(there);
            MemBuffer bytes = new DumbMemBufferImpl(program.getMemory(), there);
            InstructionPrototype prototype = program.getLanguage().parse(bytes, context, inDelaySlot);
            return new PseudoInstruction(program, there, prototype, bytes, context);
        }

        @Override
        public boolean listedInDelaySlot(Address at) {
            // Where the instruction is: an odd address in a language with a low-bit code mode names the even one below it.
            Address there = PseudoDisassembler.setTargetContextForDisassembly(
                    new PseudoDisassemblerContext(program.getProgramContext()), at);
            Instruction listed = program.getListing().getInstructionAt(there);
            return listed != null && listed.isInDelaySlot();
        }
    }

    // Another language has none of the program's context, and its own address space: the same offsets, and the context a
    // program imported under it would start with.
    private static final class OtherLanguage implements Under {
        // The context bit Ghidra's languages give the low bit of a code address, where they give it one: ARM for
        // Thumb, MIPS for its 16-bit sets. PseudoDisassembler keeps the name private.
        private static final String LOW_BIT_CODE_MODE = "LowBitCodeMode";

        private final Program program;
        private final Language language;
        private final DefaultContext defaults;
        private final Register lowBitCodeMode;
        private final StatedContext stated;

        OtherLanguage(Program program, Language language, StatedContext stated) {
            this.program = program;
            this.language = language;
            this.defaults = new DefaultContext(language);
            this.lowBitCodeMode = language.getRegister(LOW_BIT_CODE_MODE);
            this.stated = stated;
        }

        @Override
        public Instruction decode(Address at, boolean inDelaySlot) throws InsufficientBytesException,
                UnknownInstructionException, UnknownContextException, MemoryAccessException, AddressOverflowException {
            // What PseudoDisassembler.setTargetContextForDisassembly does for the program's own language: an odd
            // address is the even one below it with that bit set, and an even one keeps the context it had.
            boolean lowBit = lowBitCodeMode != null && (at.getOffset() & 1) == 1;
            long offset = lowBit ? at.getOffset() & ~1L : at.getOffset();
            byte[] buffer = new byte[MOST_BYTES];
            int read = program.getMemory().getBytes(at.getNewAddress(offset), buffer);
            Address there = language.getDefaultSpace().getAddress(offset);
            ByteMemBufferImpl bytes = new ByteMemBufferImpl(there, Arrays.copyOf(buffer, Math.max(read, 0)), language.isBigEndian());
            ProcessorContextImpl context = defaults.at(there);
            if (lowBit) {
                context.setRegisterValue(new RegisterValue(lowBitCodeMode, BigInteger.ONE));
            }
            // A range is stated in the program's addresses, which is where the bytes are read from.
            for (RegisterValue value : stated.at(at.getNewAddress(offset))) {
                context.setRegisterValue(value);
            }
            InstructionPrototype prototype = language.parse(bytes, context, inDelaySlot);
            return new PseudoInstruction(language.getAddressFactory(), there, prototype, bytes, context);
        }

        // The listing's slots were found by the program's language, whose flow need not be this one's.
        @Override
        public boolean listedInDelaySlot(Address at) {
            return false;
        }
    }
}
