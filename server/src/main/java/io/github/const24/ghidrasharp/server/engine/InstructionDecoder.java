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
import ghidra.program.model.lang.UnknownContextException;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DecodeResult;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.DecodedInstruction;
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

    static DecodeResult decode(Program program, Address start, int count, String languageId) {
        if (count < 0 || count > MAX_COUNT) {
            return DecodeResult.failure("count " + count + " is out of range: 0 for " + DEFAULT_COUNT + ", at most " + MAX_COUNT);
        }
        Language language;
        try {
            language = languageId == null || languageId.isBlank()
                    ? program.getLanguage()
                    : DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(languageId.trim()));
        } catch (LanguageNotFoundException e) {
            return DecodeResult.failure("no language " + languageId + "; list_languages gives the ids");
        }
        Under under = language.getLanguageID().equals(program.getLanguageID()) ? new OwnLanguage(program) : new OtherLanguage(program, language);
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
            Instruction decoded;
            try {
                decoded = under.decode(at, delaySlotsLeft > 0);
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

    private interface Under {
        Instruction decode(Address at, boolean inDelaySlot) throws InsufficientBytesException, UnknownInstructionException,
                UnknownContextException, MemoryAccessException, AddressOverflowException;
    }

    // The program's own language reads the context the program records at each address, as its disassembler would.
    private static final class OwnLanguage implements Under {
        private final Program program;
        private final PseudoDisassembler decoder;

        OwnLanguage(Program program) {
            this.program = program;
            this.decoder = new PseudoDisassembler(program);
        }

        @Override
        public Instruction decode(Address at, boolean inDelaySlot)
                throws InsufficientBytesException, UnknownInstructionException, UnknownContextException {
            return decoder.disassemble(at, new PseudoDisassemblerContext(program.getProgramContext()), inDelaySlot);
        }
    }

    // Another language has none of the program's context, and its own address space: the same offsets, and the context a
    // program imported under it would start with.
    private static final class OtherLanguage implements Under {
        private final Program program;
        private final Language language;
        private final DefaultContext defaults;

        OtherLanguage(Program program, Language language) {
            this.program = program;
            this.language = language;
            this.defaults = new DefaultContext(language);
        }

        @Override
        public Instruction decode(Address at, boolean inDelaySlot) throws InsufficientBytesException,
                UnknownInstructionException, UnknownContextException, MemoryAccessException, AddressOverflowException {
            byte[] buffer = new byte[MOST_BYTES];
            int read = program.getMemory().getBytes(at, buffer);
            Address there = language.getDefaultSpace().getAddress(at.getOffset());
            ByteMemBufferImpl bytes = new ByteMemBufferImpl(there, Arrays.copyOf(buffer, Math.max(read, 0)), language.isBigEndian());
            ProcessorContextImpl context = defaults.at(there);
            InstructionPrototype prototype = language.parse(bytes, context, inDelaySlot);
            return new PseudoInstruction(language.getAddressFactory(), there, prototype, bytes, context);
        }
    }
}
