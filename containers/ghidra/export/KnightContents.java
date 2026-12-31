// Writes what the analysed program holds, beside the export of its functions: its strings, its types, who calls whom, what
// refers to what, and the code of each function turned back into C. It runs for the action `contents` alone, after
// KnightExport.java, and its form is the second part of what src/knight/parse.py ghidra_json_v1 reads.
//
// Everything here is an outsider's text: a string can be written to read like an order or like a finding. So every line is plain
// printable ASCII, with each other character and each quote escaped, no text passes its cap, and each kind has a room of its own,
// so a program full of strings cannot push out the code. What did not fit, or did not come in time, is counted by kind. Knight's
// parser counts the lines and never decodes them: they are sealed evidence, and none of their text reaches a record.
// The file gets its name as the last act, so a failure anywhere leaves none (entry.sh).
// @category Knight

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.TreeMap;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class KnightContents extends HeadlessScript {
    // The form's word, the kinds of line in the order they are written, and the room of each in bytes. The parser holds the word and
    // the kinds; tests/test_ghidra_folder.py holds the two equal, and the rooms together to the entry's cap.
    private static final String FORMAT = "knight-ghidra-contents/1";
    private static final String[] KINDS = {"string", "type", "call", "reference", "code"};
    private static final long[] ROOM = {8L << 20, 4L << 20, 4L << 20, 8L << 20, 15L << 20};
    private static final int MAX_TEXT = 4096;
    private static final int MAX_NAME = 512;
    private static final int MAX_CODE = 256 * 1024;
    private static final int MAX_PARTS = 1024;
    private static final int CODE_SECONDS = 20;

    private final List<AddressSpace> spaces = new ArrayList<>();
    private final long[] written = new long[KINDS.length];
    private final long[] lines = new long[KINDS.length];
    private final long[] left = new long[KINDS.length];
    private long failed = 0;
    private long until;
    private OutputStream out;
    private MessageDigest sum;

    @Override
    public void run() throws Exception {
        String[] given = getScriptArgs();
        Path work = Path.of(given[0]);
        until = Long.parseLong(given[1]);
        // With no export there is nothing these lines could stand beside.
        if (analysisTimeoutOccurred() || !Files.exists(work.resolve("export.jsonl"))) {
            return;
        }
        for (AddressSpace space : currentProgram.getAddressFactory().getAddressSpaces()) {
            if (space.equals(currentProgram.getAddressFactory().getDefaultAddressSpace())) {
                spaces.add(0, space);
            }
            else {
                spaces.add(space);
            }
        }
        Path part = work.resolve("contents.part");
        sum = MessageDigest.getInstance("SHA-256");
        try (OutputStream file = new BufferedOutputStream(Files.newOutputStream(part), 1 << 16)) {
            out = file;
            write("{\"contents\":\"" + FORMAT + "\"}\n");
            strings();
            types();
            calls();
            references();
            code();
            String held = HexFormat.of().formatHex(sum.digest());
            TreeMap<String, String> end = new TreeMap<>();
            for (int kind = 0; kind < KINDS.length; kind++) {
                end.put(KINDS[kind], Long.toString(lines[kind]));
                end.put(KINDS[kind] + "_left", Long.toString(left[kind]));
            }
            end.put("code_failed", Long.toString(failed));
            end.put("end", "\"" + FORMAT + "\"");
            end.put("sha256", "\"" + held + "\"");
            StringBuilder text = new StringBuilder("{");
            end.forEach((key, value) -> text.append(text.length() == 1 ? "" : ",").append('"').append(key).append("\":").append(value));
            file.write((text + "}\n").getBytes(StandardCharsets.US_ASCII));
        }
        Files.move(part, work.resolve("contents.jsonl"), StandardCopyOption.ATOMIC_MOVE);
        System.err.println(String.format("knight-contents string=%d type=%d call=%d reference=%d code=%d", lines[0], lines[1], lines[2], lines[3], lines[4]));
    }

    private void write(String text) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.US_ASCII);
        out.write(bytes);
        sum.update(bytes);
    }

    private boolean late() {
        return System.currentTimeMillis() / 1000 >= until;
    }

    /** One line of a kind, or one more left out when its room is used up. */
    private void line(int kind, String rest) throws IOException {
        String text = "{\"kind\":\"" + KINDS[kind] + "\"," + rest + "}\n";
        if (written[kind] + text.length() > ROOM[kind]) {
            left[kind]++;
            return;
        }
        write(text);
        written[kind] += text.length();
        lines[kind]++;
    }

    /** A text of the program's as a JSON string of printable ASCII, cut at `most` characters. */
    private static String quoted(String text, int most) {
        StringBuilder made = new StringBuilder("\"");
        for (int n = 0; n < Math.min(text.length(), most); n++) {
            char c = text.charAt(n);
            if (c < 0x20 || c > 0x7e || c == '"' || c == '\\') {
                made.append(String.format("\\u%04x", (int) c));
            }
            else {
                made.append(c);
            }
        }
        return made.append('"').toString();
    }

    private static String text(String key, String text, int most) {
        return "\"" + key + "\":" + quoted(text, most) + ",\"" + key + "_length\":" + text.length();
    }

    /** An address as the export names it: the place of its address space, 0 for the program's own, and its offset. null is a place
        outside the program, as an imported function's is. Ghidra gives some of those an address in a block it makes up for them and
        marks as made up; a section of the file that takes that block's name has no such mark. */
    private String place(Address address) {
        MemoryBlock block = currentProgram.getMemory().getBlock(address);
        boolean madeUp = block != null && block.isExternalBlock() && block.isArtificial();
        return madeUp || !spaces.contains(address.getAddressSpace()) ? "null" : "[" + spaces.indexOf(address.getAddressSpace()) + "," + Long.toUnsignedString(address.getOffset()) + "]";
    }

    private void strings() throws Exception {
        for (Data data : currentProgram.getListing().getDefinedData(true)) {
            monitor.checkCancelled();
            if (data.hasStringValue() && data.getValue() instanceof String held) {
                if (late()) {
                    left[0]++;
                    continue;
                }
                line(0, "\"at\":" + place(data.getMinAddress()) + "," + text("text", held, MAX_TEXT));
            }
        }
    }

    private void types() throws Exception {
        for (Iterator<DataType> all = currentProgram.getDataTypeManager().getAllDataTypes(); all.hasNext();) {
            monitor.checkCancelled();
            DataType type = all.next();
            StringBuilder parts = new StringBuilder("[");
            int count = 0;
            String form;
            if (type instanceof Composite composite) {
                form = type instanceof Structure ? "structure" : "union";
                for (DataTypeComponent part : composite.getDefinedComponents()) {
                    if (count++ < MAX_PARTS) {
                        String name = part.getFieldName();
                        parts.append(count == 1 ? "" : ",").append("{\"offset\":").append(part.getOffset()).append(",\"name\":").append(quoted(name == null ? "" : name, MAX_NAME))
                            .append(",\"type\":").append(quoted(part.getDataType().getName(), MAX_NAME)).append("}");
                    }
                }
            }
            else if (type instanceof ghidra.program.model.data.Enum values) {
                form = "enumeration";
                for (String name : values.getNames()) {
                    if (count++ < MAX_PARTS) {
                        parts.append(count == 1 ? "" : ",").append("{\"value\":").append(values.getValue(name)).append(",\"name\":").append(quoted(name, MAX_NAME)).append("}");
                    }
                }
            }
            else if (type instanceof TypeDef named) {
                form = "alias";
                parts.append("{\"type\":").append(quoted(named.getDataType().getName(), MAX_NAME)).append("}");
                count = 1;
            }
            else if (type instanceof FunctionDefinition signature) {
                form = "signature";
                parts.append("{\"type\":").append(quoted(signature.getPrototypeString(), MAX_TEXT)).append("}");
                count = 1;
            }
            else {
                continue;
            }
            if (late()) {
                left[1]++;
                continue;
            }
            line(1, "\"form\":\"" + form + "\"," + text("name", type.getName(), MAX_NAME) + ",\"size\":" + type.getLength() + ",\"parts\":" + parts + "],\"parts_all\":" + count);
        }
    }

    private void calls() throws Exception {
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            if (late()) {
                left[2] += function.getCalledFunctions(monitor).size();
                continue;
            }
            // Ghidra hands these over as a set, in another order on each run, and one file is to give one output.
            List<Function> all = new ArrayList<>(function.getCalledFunctions(monitor));
            all.sort(Comparator.comparing(Function::getEntryPoint));
            for (Function called : all) {
                String to = place(called.getEntryPoint());
                line(2, "\"from\":" + place(function.getEntryPoint()) + ",\"to\":" + to + ",\"outside\":" + to.equals("null") + ","
                    + text("name", called.getName(true), MAX_NAME));
            }
        }
    }

    private void references() throws Exception {
        ReferenceIterator all = currentProgram.getReferenceManager().getReferenceIterator(currentProgram.getMinAddress());
        while (all.hasNext()) {
            monitor.checkCancelled();
            Reference reference = all.next();
            if (!reference.isMemoryReference() && !reference.isExternalReference()) {
                continue;
            }
            if (late()) {
                left[3]++;
                continue;
            }
            line(3, "\"from\":" + place(reference.getFromAddress()) + ",\"to\":" + place(reference.getToAddress()) + ",\"type\":" + quoted(reference.getReferenceType().getName(), MAX_NAME));
        }
    }

    private void code() throws Exception {
        DecompInterface decompiler = new DecompInterface();
        try {
            boolean open = decompiler.openProgram(currentProgram);
            for (Function function : currentProgram.getFunctionManager().getFunctionsNoStubs(true)) {
                monitor.checkCancelled();
                if (function.isThunk()) {
                    continue;
                }
                if (late() || written[4] >= ROOM[4]) {
                    left[4]++;
                    continue;
                }
                DecompileResults answer = open ? decompiler.decompileFunction(function, CODE_SECONDS, monitor) : null;
                if (answer == null || !answer.decompileCompleted() || answer.getDecompiledFunction() == null) {
                    failed++;
                    continue;
                }
                line(4, "\"at\":" + place(function.getEntryPoint()) + "," + text("name", function.getName(true), MAX_NAME) + ","
                    + text("signature", answer.getDecompiledFunction().getSignature(), MAX_TEXT) + "," + text("text", answer.getDecompiledFunction().getC(), MAX_CODE));
            }
        }
        finally {
            decompiler.dispose();
        }
    }
}
