package io.github.const24.ghidrasharp.server.engine;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.util.ProgramContextImpl;

/** The context a program imported under a language starts with, for decoding under a language no program holds. */
final class DefaultContext {

    private final Language language;
    private final ProgramContextImpl defaults;

    // A bare ProcessorContextImpl holds no value, which decodes as if every context bit were zero: ARM:LE:32:Cortex as ARM
    // rather than the Thumb its processor specification sets, x86:LE:32 as 16-bit code. A new program gets the language's
    // settings, as here, and its compiler specification's; no compiler specification Ghidra 12.2 ships sets any.
    DefaultContext(Language language) {
        this.language = language;
        this.defaults = new ProgramContextImpl(language);
        language.applyContextSettings(defaults);
    }

    /** A context holding the language's defaults at an address of its own space. */
    ProcessorContextImpl at(Address at) {
        ProcessorContextImpl context = new ProcessorContextImpl(language);
        RegisterValue value = defaults.getDisassemblyContext(at);
        if (value != null && value.hasAnyValue()) {
            context.setRegisterValue(value);
        }
        return context;
    }
}
