package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.ContextValue;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.Function;

/** Values a caller states for fields of a language's context register, each checked against the language before any is used. */
final class StatedContext {

    // A language's fields are a few dozen at most, and the refusal that lists them is read by a person.
    private static final int MOST_NAMES_LISTED = 64;

    /** start and end are null for a value stated everywhere. */
    private record Stated(Register field, BigInteger value, Address start, Address end) {
        boolean everywhere() {
            return start == null;
        }

        boolean holds(Address at) {
            return everywhere()
                    || (start.getAddressSpace().equals(at.getAddressSpace()) && start.compareTo(at) <= 0 && end.compareTo(at) >= 0);
        }

        String where() {
            return everywhere() ? "everywhere" : start + " to " + end;
        }
    }

    // Those stated everywhere first, so that one stated for a range is set over them.
    private final List<Stated> values;

    private StatedContext(List<Stated> values) {
        this.values = values;
    }

    /**
     * Checks every entry against the language and against the others.
     *
     * @param addressOf reads an address of the program, or gives null for text that is none
     * @throws IllegalArgumentException naming the first entry the language does not take
     */
    static StatedContext of(Language language, List<ContextValue> stated, Function<String, Address> addressOf) {
        List<Stated> values = new ArrayList<>();
        for (ContextValue entry : stated) {
            Register field = fieldOf(language, entry.register());
            BigInteger value = new BigInteger(Long.toUnsignedString(entry.value()));
            if (value.bitLength() > field.getBitLength()) {
                throw new IllegalArgumentException("context entry '" + field.getName() + "': " + value + " is past its width, "
                        + field.getBitLength() + (field.getBitLength() == 1 ? " bit" : " bits"));
            }
            String start = entry.start() == null ? "" : entry.start().trim();
            String end = entry.end() == null ? "" : entry.end().trim();
            if (start.isEmpty() != end.isEmpty()) {
                throw new IllegalArgumentException("context entry '" + field.getName() + "': " + (start.isEmpty() ? "end" : "start")
                        + " is stated alone; a range takes start and end, and neither says everywhere");
            }
            Stated one = start.isEmpty()
                    ? new Stated(field, value, null, null)
                    : new Stated(field, value, addressIn(field, "start", start, addressOf), addressIn(field, "end", end, addressOf));
            if (!one.everywhere() && (!one.start().getAddressSpace().equals(one.end().getAddressSpace())
                    || one.start().compareTo(one.end()) > 0)) {
                throw new IllegalArgumentException("context entry '" + field.getName() + "': end " + end + " is before start " + start);
            }
            for (Stated other : values) {
                if (other.field().equals(field) && overlap(other, one)) {
                    throw new IllegalArgumentException("context entry '" + field.getName() + "' is stated twice: "
                            + other.where() + " and " + one.where());
                }
            }
            values.add(one);
        }
        values.sort(Comparator.comparing(value -> !value.everywhere()));
        return new StatedContext(values);
    }

    private static Register fieldOf(Language language, String name) {
        String asked = name == null ? "" : name.trim();
        List<String> fields = language.getContextRegisters().stream()
                .filter(register -> !register.isBaseRegister())
                .map(Register::getName)
                .sorted()
                .toList();
        if (fields.isEmpty()) {
            throw new IllegalArgumentException("context entry '" + asked + "': " + language.getLanguageID() + " has no context register");
        }
        // By its own name alone, so that one field has one spelling: an alias would be a second name for the same import.
        Register field = fields.contains(asked) ? language.getRegister(asked) : null;
        if (field == null) {
            String listed = String.join(", ", fields.subList(0, Math.min(fields.size(), MOST_NAMES_LISTED)));
            throw new IllegalArgumentException("context entry '" + asked + "': " + language.getLanguageID()
                    + " has no such field in its context register; it has " + listed
                    + (fields.size() > MOST_NAMES_LISTED ? " and " + (fields.size() - MOST_NAMES_LISTED) + " more" : ""));
        }
        return field;
    }

    private static Address addressIn(Register field, String which, String text, Function<String, Address> addressOf) {
        Address at = addressOf.apply(text);
        if (at == null) {
            throw new IllegalArgumentException("context entry '" + field.getName() + "': bad " + which + ": " + text);
        }
        return at;
    }

    private static boolean overlap(Stated a, Stated b) {
        if (a.everywhere() || b.everywhere()) {
            return a.everywhere() && b.everywhere();
        }
        return a.start().getAddressSpace().equals(b.start().getAddressSpace())
                && a.start().compareTo(b.end()) <= 0 && b.start().compareTo(a.end()) <= 0;
    }

    /**
     * Sets every value in the program, inside the caller's transaction.
     *
     * @throws IllegalArgumentException for a range that holds none of the program's memory
     * @throws ContextChangeException where an instruction already stands
     */
    void applyTo(Program p) throws ContextChangeException {
        ProgramContext context = p.getProgramContext();
        for (Stated value : values) {
            if (!value.everywhere()) {
                if (!p.getMemory().intersects(value.start(), value.end())) {
                    throw new IllegalArgumentException("context entry '" + value.field().getName() + "': the program has no memory in "
                            + value.where());
                }
                context.setValue(value.field(), value.start(), value.end(), value.value());
                continue;
            }
            // Where the program has memory, which is where code can be: the rest of the space holds nothing to decode.
            for (AddressRange range : p.getMemory()) {
                context.setValue(value.field(), range.getMinAddress(), range.getMaxAddress(), value.value());
            }
        }
    }

    /** The values that hold at an address of the program, one stated for a range after the one stated everywhere. */
    List<RegisterValue> at(Address at) {
        List<RegisterValue> held = new ArrayList<>();
        for (Stated value : values) {
            if (value.holds(at)) {
                held.add(new RegisterValue(value.field(), value.value()));
            }
        }
        return held;
    }
}
