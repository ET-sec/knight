// Asks Ghidra's decompiler once more about each function that holds a jump worked out while the program runs, and leaves the mark
// `asked` in the call's folder only when every one of them got an answer. KnightExport.java says in_part without the mark.
//
// The step that finds where a `switch` goes (Decompiler Switch Analysis) hands such functions to the decompiler, a native
// program. When that program crashes or runs out of time, Ghidra 12.2 writes nothing anywhere: the step drops the function
// (DecompilerSwitchAnalysisCmd.analyzeFunction) and the analysis is called a success, so no listener can hear it and the
// code behind that jump goes missing in silence (Ghidra issues 10133, 10035 and 10066). So it is asked here again, set up as
// the step sets it up.
//
// Every such jump is asked about, whatever targets the program holds for it. The constant analyzer runs after the step and
// writes down each target it can guess from a known number (SymbolicPropogator.makeReference), one or several, so no count of
// targets says that the decompiler lived. The jump's kind is the processor's own, since another analyzer can turn a jump to
// the start of a function into a call (SharedReturnAnalysisCmd).
//
// It writes no word of the binary: what the decompiler answers is held to the one question, whether it answered, and the
// first that did not ends the look. An answer that names targets the program does not have counts as none, since then the
// step lost them. The mark is made and not taken away, so whatever goes wrong here ends as in_part.
// @category Knight

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.core.analysis.SwitchAnalysisDecompileConfigurer;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.util.UndefinedFunction;
import ghidra.util.exception.CancelledException;

public class KnightAsk extends HeadlessScript {
    // How long one function may take, and how long after the start of the look another one is still begun.
    private static final int ASK_SECONDS = 30;
    private static final int LOOK_SECONDS = 60;

    // What Ghidra's own step takes for the default case (DecompilerSwitchAnalysisCmd.DEFAULT_CASE_VALUE).
    private static final int DEFAULT_CASE = 0xbad1abe1;

    /** Whether an answer names a target of a jump of this function that the program does not hold as one. The default case is
        left out, as Ghidra's step leaves it out: it is the first case with no value, or the one with the value above. */
    private boolean lost(Function function, DecompileResults answer) {
        for (JumpTable table : answer.getHighFunction().getJumpTables()) {
            Instruction jump = currentProgram.getListing().getInstructionAt(table.getSwitchAddress());
            if (jump == null || table.isEmpty()) {
                continue;
            }
            Function owner = currentProgram.getFunctionManager().getFunctionContaining(table.getSwitchAddress());
            if (owner != null && !owner.equals(function)) {
                continue;
            }
            Set<Address> held = new HashSet<>();
            for (Reference reference : jump.getReferencesFrom()) {
                held.add(reference.getToAddress());
            }
            Address[] cases = table.getCases();
            Integer[] values = table.getLabelValues();
            for (int n = 0; n < cases.length; n++) {
                boolean byDefault = n == values.length || n < values.length && values[n] == DEFAULT_CASE;
                if (!byDefault && !held.contains(cases[n])) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean answered() throws Exception {
        long began = System.nanoTime();
        Set<Address> seen = new HashSet<>();
        DecompInterface decompiler = new DecompInterface();
        try {
            new SwitchAnalysisDecompileConfigurer(currentProgram).configure(decompiler);
            if (!decompiler.openProgram(currentProgram)) {
                return false;
            }
            for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
                monitor.checkCancelled();
                FlowType flow = instruction.getPrototype().getFlowType(instruction.getInstructionContext());
                if (!flow.isJump() || !flow.isComputed()) {
                    continue;
                }
                // Asked first: looking for the function around a jump takes time too, and there can be very many jumps.
                if (System.nanoTime() - began > LOOK_SECONDS * 1_000_000_000L) {
                    return false;
                }
                Address at = instruction.getMinAddress();
                Function function = currentProgram.getFunctionManager().getFunctionContaining(at);
                if (function == null) {
                    function = UndefinedFunction.findFunctionUsingSimpleBlockModel(currentProgram, at, monitor);
                }
                // The step asks about no stub that only jumps on, and about no jump that stands in nothing like a function.
                if (function == null || function.isThunk() || !seen.add(function.getEntryPoint())) {
                    continue;
                }
                DecompileResults answer = decompiler.decompileFunction(function, ASK_SECONDS, monitor);
                if (!answer.decompileCompleted() || lost(function, answer)) {
                    return false;
                }
            }
            return true;
        }
        finally {
            decompiler.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        // A run whose time ran out gives no export at all, so there is nothing to ask.
        if (analysisTimeoutOccurred()) {
            return;
        }
        try {
            if (answered()) {
                Files.createFile(Path.of(getScriptArgs()[0]).resolve("asked"));
            }
        }
        catch (CancelledException e) {
            throw e;
        }
        catch (Throwable e) {
            // One more way to be left without the mark, a Java that ran out of memory among them. Thrown on, it would stop the
            // export script, and the file would keep itself from being listed at all.
            return;
        }
    }
}
