package io.github.const24.ghidrasharp.server.engine;

import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;

/** Reads an import's tables of code pointers into the places they lead to. */
final class PointerTables {

    static final int MOST_POINTERS = 4096;

    /** One pointer: where it is, and the code it leads to, or why it leads nowhere. */
    record Pointed(String slot, Address target, String reason, String detail) {
    }

    private PointerTables() {
    }

    // Inside the placement's transaction, after the memory plan and before the entry is decoded: the instruction-set bit
    // goes into the context at the target, and Ghidra refuses that change once anything decoded there under the default.
    static List<Pointed> read(Program p, List<GhidraEngine.PointerTable> tables) {
        List<Pointed> out = new ArrayList<>();
        int size = p.getDefaultPointerSize();
        for (GhidraEngine.PointerTable table : tables) {
            if (table.count() < 1 || table.count() > MOST_POINTERS) {
                throw new IllegalArgumentException("pointer table at " + table.address() + ": count is " + table.count()
                        + "; it takes 1 to " + MOST_POINTERS);
            }
            Address start = GhidraLibraryEngine.parseAddressIn(p, table.address());
            if (start == null) {
                out.add(new Pointed(table.address(), null, "bad_address", "not an address: " + table.address()));
                continue;
            }
            for (int i = 0; i < table.count(); i++) {
                Address slot;
                try {
                    slot = start.addNoWrap((long) i * size);
                } catch (AddressOverflowException e) {
                    out.add(new Pointed(table.address(), null, "no_bytes", "the table runs past the end of the address space"));
                    break;
                }
                out.add(at(p, slot, size));
            }
        }
        return out;
    }

    private static Pointed at(Program p, Address slot, int size) {
        Memory memory = p.getMemory();
        long value;
        try {
            value = switch (size) {
                case 2 -> memory.getShort(slot) & 0xffffL;
                case 4 -> memory.getInt(slot) & 0xffffffffL;
                case 8 -> memory.getLong(slot);
                default -> throw new IllegalArgumentException("a pointer of " + size + " bytes is not read here");
            };
        } catch (MemoryAccessException e) {
            return new Pointed(slot.toString(), null, "no_bytes", "no initialized bytes hold a pointer at " + slot);
        }
        // An unused slot of a vector or handler table, and where address 0 holds bytes it read as a handler found there.
        if (value == 0) {
            return new Pointed(slot.toString(), null, "null_pointer", "the pointer at " + slot + " is 0, an unused slot");
        }
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();
        Address target;
        try {
            target = space.getAddress(value);
        } catch (AddressOutOfBoundsException e) {
            return new Pointed(slot.toString(), null, "bad_address",
                    "the pointer at " + slot + " holds " + Long.toHexString(value) + ", outside " + space.getName());
        }
        return new Pointed(slot.toString(), PseudoDisassembler.setTargetContextForDisassembly(p, target), "", "");
    }
}
