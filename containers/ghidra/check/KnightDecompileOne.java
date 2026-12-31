// Knight's decompile check for the ghidra image: decompiles every function of the imported program with a limit of 30
// seconds each, and prints one line of two counts. It prints no name, address or text of the program, since each is
// chosen by whoever made the binary. containers/ghidra/README.md says how to run it.
// @category Knight

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class KnightDecompileOne extends GhidraScript {
    private static final int SECONDS = 30;

    @Override
    public void run() throws Exception {
        int ok = 0;
        int failed = 0;
        DecompInterface decompiler = new DecompInterface();
        try {
            boolean open = decompiler.openProgram(currentProgram);
            for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                DecompileResults results = open ? decompiler.decompileFunction(function, SECONDS, monitor) : null;
                if (results != null && results.decompileCompleted()) {
                    ok++;
                }
                else {
                    failed++;
                }
            }
        }
        finally {
            decompiler.dispose();
        }
        System.out.println(String.format("knight-decompile ok=%d failed=%d", ok, failed));
    }
}
