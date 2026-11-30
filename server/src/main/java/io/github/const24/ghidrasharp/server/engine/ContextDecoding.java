package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.mem.MemoryAccessException;
import io.github.const24.ghidrasharp.server.engine.GhidraEngine.ContextDecodes;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Places the program's own language decodes once one field of its context register holds another value. */
final class ContextDecoding {

    // A field wider than four bits is tried at its first sixteen values: a mode is a bit or two, and a wide field
    // is a counter or an address.
    private static final int VALUES_TRIED = 16;

    // Every field at every value is tried at each place, a hundred parses and more on a processor with modes, so on a
    // large image imported under the wrong mode the trial was most of what the flow counts cost. The lowest places
    // are tried, and the reply says how many.
    static final int PLACES_AT_MOST = 1024;

    private record Setting(String field, long value) {
    }

    private ContextDecoding() {
    }

    /** The places the settings are tried at, of these in address order: none where the language has no context register. */
    static List<Address> triedOf(Program program, List<Address> places) {
        Register base = program.getLanguage().getContextBaseRegister();
        if (base == null || base == Register.NO_CONTEXT) {
            return List.of();
        }
        return places.subList(0, Math.min(places.size(), PLACES_AT_MOST));
    }

    /** For each field and value that decodes the bytes at any of these places, how many: most first. */
    static List<ContextDecodes> decodedUnder(Program program, Collection<Address> places) {
        Language language = program.getLanguage();
        Register base = language.getContextBaseRegister();
        if (places.isEmpty() || base == null || base == Register.NO_CONTEXT) {
            return List.of();
        }
        Map<Setting, Integer> decoded = new LinkedHashMap<>();
        for (Address place : places) {
            byte[] buffer = new byte[FlowGapCounter.PLACE_BYTES];
            int read;
            try {
                read = program.getMemory().getBytes(place, buffer);
            } catch (MemoryAccessException e) {
                continue;
            }
            byte[] bytes = read == buffer.length ? buffer : Arrays.copyOf(buffer, Math.max(read, 0));
            RegisterValue stored = program.getProgramContext().getDisassemblyContext(place);
            if (stored == null) {
                stored = new RegisterValue(base);
            }
            for (Register field : base.getChildRegisters()) {
                RegisterValue now = stored.getRegisterValue(field);
                long current = now == null ? 0 : now.getUnsignedValueIgnoreMask().longValue();
                long values = field.getBitLength() >= 4 ? VALUES_TRIED : 1L << field.getBitLength();
                for (long value = 0; value < values; value++) {
                    if (value == current) {
                        continue;
                    }
                    ProcessorContextImpl context = new ProcessorContextImpl(language);
                    context.setRegisterValue(stored.assign(field, BigInteger.valueOf(value)));
                    try {
                        language.parse(new ByteMemBufferImpl(place, bytes, language.isBigEndian()), context, false);
                        decoded.merge(new Setting(field.getName(), value), 1, Integer::sum);
                    } catch (Exception undecodable) {
                        // no instruction under this setting either
                    }
                }
            }
        }
        List<ContextDecodes> out = new ArrayList<>(decoded.size());
        decoded.forEach((setting, count) -> out.add(new ContextDecodes(setting.field(), setting.value(), count)));
        out.sort(Comparator.comparingInt(ContextDecodes::flowTargets).reversed()
                .thenComparing(ContextDecodes::field).thenComparingLong(ContextDecodes::value));
        return out;
    }
}
