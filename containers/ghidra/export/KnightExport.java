// Writes Knight's canonical export of the analysed program, the form src/knight/parse.py ghidra_json_v1 reads and holds
// to its last byte: a header, one line for each function in address order, and a trailer that counts and hashes the
// lines before it. containers/ghidra/README.md says what a line holds.
//
// The program is an outsider's. An import's name is written only when it is a C identifier of at most 64 characters;
// every other name is counted. No name of a function, no string, no comment, no decompiled text and no path is read
// into the export: for the action `contents` KnightContents.java writes those into a part of their own behind it. The file gets its
// name as the last act, so a failure anywhere leaves no export (entry.sh).
// @category Knight

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileBytesProvider;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.util.opinion.MachoPrelinkUtils;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.reloc.RelocationTable;
import ghidra.program.model.symbol.Reference;

public class KnightExport extends HeadlessScript {
    // Each limit is the parser's of the same name; tests/test_ghidra_folder.py holds them equal.
    private static final String FORMAT = "knight-ghidra-export/1";
    private static final int MAX_FUNCTIONS = 50_000;
    private static final int MAX_IMPORTS = 64;
    private static final int MAX_CALLERS = 32;
    private static final int MAX_TOTAL_CALLERS = 65_536;
    private static final int MAX_TOTAL_IMPORTS = 65_536;
    private static final long MAX_COUNT = 0xFFFFFFFFL;
    private static final Set<String> LANGUAGES = Set.of("x86:LE:32:default", "x86:LE:64:default", "AARCH64:LE:64:v8A",
        "AARCH64:LE:64:AppleSilicon", "ARM:LE:32:v8");
    private static final Pattern NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,63}");
    private static final String MACHO = "Mac OS X Mach-O";
    // The names of Ghidra's own loaders for the three kinds the entry lets through (ElfLoader, PeLoader, MachoLoader).
    // Each with the word the header has for it, so a file Ghidra took in any other way has none and gives no export.
    private static final Map<String, String> KINDS = Map.of("Executable and Linking Format (ELF)", "elf", "Portable Executable (PE)", "pe", MACHO, "macho");
    private static final int MH_PIE = 0x200000;

    /** An address as the export names it: the place of its address space, 0 for the program's own, and its offset. */
    private record Place(int segment, long offset) implements Comparable<Place> {
        @Override
        public int compareTo(Place other) {
            int first = Integer.compare(segment, other.segment);
            return first != 0 ? first : Long.compareUnsigned(offset, other.offset);
        }

        String pair() {
            return "[" + segment + "," + Long.toUnsignedString(offset) + "]";
        }
    }

    /** What one function calls outside the program: each name with its call sites, and the names that are no identifier. */
    private static final class Calls {
        final Map<String, Long> named = new TreeMap<>();
        final Set<String> unnamed = new HashSet<>();
    }

    private final List<AddressSpace> spaces = new ArrayList<>();
    private final Map<Place, Function> functions = new TreeMap<>();
    private final Map<Place, Calls> calls = new HashMap<>();
    private final Map<Place, TreeSet<Place>> callers = new HashMap<>();
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private int lines = 0;
    private boolean cutShort = false;

    @Override
    public void run() throws Exception {
        String[] given = getScriptArgs();
        Path work = Path.of(given[0]);
        if (analysisTimeoutOccurred()) {
            Files.createFile(work.resolve("deadline"));
            return;
        }
        if (Files.exists(work.resolve("export.jsonl"))) {
            Files.createFile(work.resolve("several"));
            return;
        }
        if (!Files.exists(work.resolve("prepared"))) {
            throw new IllegalStateException("the analyzers were not set, so Ghidra's own defaults ran, Function ID among them");
        }
        long importLines = Long.parseLong(Files.readString(work.resolve("prepared")));
        boolean clean = Files.exists(work.resolve("clean"));
        boolean answered = Files.exists(work.resolve("asked"));
        String language = currentProgram.getLanguageID().getIdAsString();
        // In a stripped Thumb program 12.2 finds far fewer functions than there are and gives no sign of it (Ghidra issue 10200).
        // What it missed is the Thumb code itself, so what it found cannot tell: every 32 bit ARM program is `in_part`.
        boolean arm = language.startsWith("ARM:");
        if (!LANGUAGES.contains(language) || !KINDS.containsKey(currentProgram.getExecutableFormat())) {
            Files.createFile(work.resolve("kind"));
            return;
        }
        if (MACHO.equals(currentProgram.getExecutableFormat()) && carriesOthers()) {
            Files.createFile(work.resolve("several"));
            return;
        }
        if (!given[1].equals(currentProgram.getExecutableSHA256())) {
            throw new IllegalStateException("the program is not the file the entry handed over");
        }
        Set<String> sinks = new HashSet<>(Files.readAllLines(sourceFile.getParentFile().getFile(false).toPath().resolve("sinks.txt"), StandardCharsets.US_ASCII));

        gather();
        // A run whose time ran out never comes here: it left at the top with no export. `finished` is said when no analyzer
        // failed, the import logged no error, the decompiler answered for every jump worked out in the run (KnightAsk.java), the
        // processor is no 32 bit ARM and every executable byte of the file was laid out; anything less is `in_part`,
        // and the export still counts. An honest file can have places Ghidra marks as errors, bytes it could not read as an
        // instruction or a relocation it could not do, and messages of the loader, so those two are counted and turn no word.
        AddressSetView code = runnable();
        long left = left();
        long codeBytes = code.getNumAddresses() + left;
        if (codeBytes > MAX_COUNT) {
            // A file of 64 MiB comes to this only by laying its bytes out many times over.
            Files.createFile(work.resolve("kind"));
            return;
        }
        long unread = codeBytes - code.intersect(covered()).getNumAddresses();
        line("{\"analysis\":\"" + (clean && answered && !arm && left == 0 && !cutShort ? "finished" : "in_part") + "\",\"artifact_sha256\":\"" + given[1]
            + "\",\"code_bytes\":" + codeBytes + ",\"code_unread\":" + unread
            + ",\"error_marks\":" + currentProgram.getBookmarkManager().getBookmarkCount(BookmarkType.ERROR)
            + ",\"fid\":\"" + (given[2].equals("contents") ? "on" : "off") + "\",\"format\":\"" + FORMAT + "\",\"image_base\":" + Long.toUnsignedString(currentProgram.getImageBase().getOffset())
            + ",\"import_lines\":" + importLines
            + ",\"language\":\"" + language + "\",\"loader\":\"" + KINDS.get(currentProgram.getExecutableFormat()) + "\",\"pie\":" + pie() + "}");
        int dropped = body(sinks);
        String sum = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(out.toByteArray()));
        line("{\"functions_dropped\":" + dropped + ",\"lines\":" + lines + ",\"sha256\":\"" + sum + "\",\"trailer\":\"end\"}");

        Path part = work.resolve("export.part");
        Files.write(part, out.toByteArray());
        Files.move(part, work.resolve("export.jsonl"), StandardCopyOption.ATOMIC_MOVE);
        System.err.println(String.format("knight-export functions=%d dropped=%d", lines - 2, dropped));
    }

    /** The bytes a processor may run, as Ghidra laid them out: what it calls executable, and every byte of a part the file
        calls so, whatever Ghidra calls it. It gives a Mac program's section that word by its name and its attributes, and
        the Mac goes by the segment alone, so code in a section of another name would stand in no number. */
    private AddressSetView runnable() throws Exception {
        List<long[]> parts = inside();
        AddressSet code = currentProgram.getMemory().getExecuteSet().intersect(currentProgram.getMemory().getLoadedAndInitializedAddressSet());
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            for (MemoryBlockSourceInfo source : block.getSourceInfos()) {
                long from = source.getFileBytesOffset();
                if (!block.isLoaded() || from < 0) {
                    continue;
                }
                for (long[] part : parts) {
                    long first = Math.max(part[0], from);
                    long last = Math.min(part[1], from + source.getLength()) - 1;
                    if (first <= last) {
                        code.add(source.getMinAddress().add(first - from), source.getMinAddress().add(last - from));
                    }
                }
            }
        }
        return code;
    }

    /** What the functions cover, stubs with them. What is left of the code was looked at as no function: padding, tables,
        or a function Ghidra did not find, which nothing else in the export says. */
    private AddressSet covered() throws Exception {
        AddressSet seen = new AddressSet();
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            seen.add(function.getBody());
        }
        return seen;
    }

    /** The parts of the file its own headers call executable, each as its place in the file and its length. A loader skips
        what it cannot place and says so in the log alone, so what it laid out is held to what the file says. An ELF object
        file has no such part, so nothing of it can be held to anything: `cutShort`. A Windows program whose sections lie closer
        than a page is mapped whole, as one executable piece (re-identify's wx_segment says why). */
    private List<long[]> claimed() throws Exception {
        List<long[]> parts = new ArrayList<>();
        String loader = KINDS.get(currentProgram.getExecutableFormat());
        if (loader.equals("elf")) {
            boolean wide = number(4, 1) == 2;
            long at = number(wide ? 32 : 28, wide ? 8 : 4);
            long each = number(wide ? 54 : 42, 2);
            cutShort |= number(wide ? 56 : 44, 2) == 0;
            for (long n = number(wide ? 56 : 44, 2); n > 0; n--, at += each) {
                if (number(at, 4) == 1 && (number(at + (wide ? 4 : 24), 4) & 1) != 0) {
                    parts.add(new long[] {number(at + (wide ? 8 : 4), wide ? 8 : 4), number(at + (wide ? 32 : 16), wide ? 8 : 4)});
                }
            }
        }
        else if (loader.equals("pe")) {
            long head = number(60, 4);
            long at = head + 24 + number(head + 20, 2);
            if (number(head + 24 + 32, 4) < 4096) {
                // As far as SizeOfImage says: a signed file holds its certificate behind that, which is no part of it.
                parts.add(new long[] {0, Math.min(number(head + 24 + 56, 4), currentProgram.getMemory().getAllFileBytes().get(0).getSize())});
            }
            for (long n = number(head + 6, 2); n > 0; n--, at += 40) {
                if ((number(at + 36, 4) & 0x20000000L) != 0) {
                    long virtual = number(at + 8, 4);
                    long raw = number(at + 16, 4);
                    parts.add(new long[] {number(at + 20, 4), virtual == 0 ? raw : Math.min(virtual, raw)});
                }
            }
        }
        else {
            boolean wide = number(0, 4) == 0xFEEDFACFL;
            long at = wide ? 32 : 28;
            for (long n = number(16, 4); n > 0; n--, at += number(at + 4, 4)) {
                if (number(at, 4) == (wide ? 0x19 : 0x1) && (number(at + (wide ? 60 : 44), 4) & 4) != 0) {
                    parts.add(new long[] {number(at + (wide ? 40 : 32), wide ? 8 : 4), number(at + (wide ? 48 : 36), wide ? 8 : 4)});
                }
            }
        }
        return parts;
    }

    /** Those parts as far as the file goes, each as its first place and the one past its last. A part said to go on past
        the end of the file sets `cutShort`. Parts that touch are joined, so a table that names one place many times costs
        no more than one that names it once. */
    private List<long[]> inside() throws Exception {
        long size = currentProgram.getMemory().getAllFileBytes().get(0).getSize();
        List<long[]> parts = new ArrayList<>();
        for (long[] part : claimed()) {
            boolean whole = part[0] >= 0 && part[1] >= 0 && part[0] <= size && part[1] <= size - part[0];
            cutShort |= !whole;
            if (part[0] >= 0 && part[0] < size) {
                parts.add(new long[] {part[0], whole ? part[0] + part[1] : size});
            }
        }
        parts.sort((a, b) -> Long.compare(a[0], b[0]));
        List<long[]> joined = new ArrayList<>();
        for (long[] part : parts) {
            long[] last = joined.isEmpty() ? null : joined.get(joined.size() - 1);
            if (last != null && part[0] <= last[1]) {
                last[1] = Math.max(last[1], part[1]);
            }
            else {
                joined.add(part);
            }
        }
        return joined;
    }

    /** How many executable bytes of the file, zeros apart, stand in no block Ghidra loaded. Zeros are apart since its ELF
        loader leaves out small runs of them on purpose. */
    private long left() throws Exception {
        FileBytes bytes = currentProgram.getMemory().getAllFileBytes().get(0);
        BitSet placed = new BitSet();
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            for (MemoryBlockSourceInfo source : block.getSourceInfos()) {
                long from = source.getFileBytesOffset();
                if (block.isLoaded() && from >= 0) {
                    placed.set((int) from, (int) Math.min(from + source.getLength(), bytes.getSize()));
                }
            }
        }
        long count = 0;
        for (long[] part : inside()) {
            for (int at = placed.nextClearBit((int) part[0]); at < part[1]; at = placed.nextClearBit(at + 1)) {
                count += bytes.getOriginalByte(at) != 0 ? 1 : 0;
                placed.set(at);
            }
        }
        return count;
    }

    /** A whole number of the file's own bytes, its lowest byte first, as every file the entry lets through has it. */
    private long number(long at, int size) throws Exception {
        FileBytes bytes = currentProgram.getMemory().getAllFileBytes().get(0);
        long value = 0;
        for (int n = size - 1; n >= 0; n--) {
            value = value << 8 | bytes.getOriginalByte(at + n) & 0xFF;
        }
        return value;
    }

    /** Whether Ghidra laid other programs out beside this one: the two questions its own Mach-O loader asks before it does
        (MachoLoader.load). The entry follows the load commands first; this is the second lock, in Ghidra's own reading. */
    private boolean carriesOthers() throws Exception {
        for (FileBytes bytes : currentProgram.getMemory().getAllFileBytes()) {
            try (ByteProvider provider = new FileBytesProvider(bytes)) {
                if (MachoPrelinkUtils.isMachoPrelink(provider, monitor) || MachoPrelinkUtils.isMachoFileset(provider)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The functions of the program and who calls whom. A thunk, a stub that only jumps on, is no function of its own: a
        call to one counts as a call to what it stands for. */
    private void gather() throws Exception {
        for (AddressSpace space : currentProgram.getAddressFactory().getAddressSpaces()) {
            if (space.equals(currentProgram.getAddressFactory().getDefaultAddressSpace())) {
                spaces.add(0, space);
            }
            else {
                spaces.add(space);
            }
        }
        FunctionManager manager = currentProgram.getFunctionManager();
        for (Function function : manager.getFunctionsNoStubs(true)) {
            if (!function.isThunk()) {
                functions.put(place(function.getEntryPoint()), function);
            }
        }
        for (Map.Entry<Place, Function> held : functions.entrySet()) {
            monitor.checkCancelled();
            Calls made = new Calls();
            calls.put(held.getKey(), made);
            for (Instruction instruction : currentProgram.getListing().getInstructions(held.getValue().getBody(), true)) {
                // One call site counts once for each function it can reach, however many references Ghidra gave it.
                Set<Function> reached = new HashSet<>();
                for (Reference reference : instruction.getReferencesFrom()) {
                    boolean call = reference.getReferenceType().isCall();
                    if (!call && !reference.getReferenceType().isJump()) {
                        continue;
                    }
                    Function target = manager.getFunctionAt(reference.getToAddress());
                    if (target != null && (call || !target.equals(held.getValue()))) {
                        reached.add(target.isThunk() ? target.getThunkedFunction(true) : target);
                    }
                }
                for (Function target : reached) {
                    if (target.isExternal()) {
                        name(made, target.getName());
                    }
                    else {
                        callers.computeIfAbsent(place(target.getEntryPoint()), key -> new TreeSet<>()).add(held.getKey());
                    }
                }
            }
        }
    }

    private void name(Calls made, String name) {
        // A Mach-O symbol carries one underscore of its own before the name the source used.
        String plain = MACHO.equals(currentProgram.getExecutableFormat()) && name.startsWith("_") ? name.substring(1) : name;
        if (NAME.matcher(plain).matches()) {
            made.named.merge(plain, 1L, Long::sum);
        }
        else {
            made.unnamed.add(plain);
        }
    }

    /** Every function line up to the parser's caps, and how many functions stand past them. */
    private int body(Set<String> sinks) throws Exception {
        int written = 0;
        int totalCallers = 0;
        int totalImports = 0;
        for (Map.Entry<Place, Function> held : functions.entrySet()) {
            Calls made = calls.get(held.getKey());
            Map<String, Long> kept = kept(made.named, sinks);
            TreeSet<Place> from = callers.getOrDefault(held.getKey(), new TreeSet<>());
            int shown = Math.min(from.size(), MAX_CALLERS);
            if (written == MAX_FUNCTIONS || totalCallers + shown > MAX_TOTAL_CALLERS || totalImports + kept.size() > MAX_TOTAL_IMPORTS) {
                return functions.size() - written;
            }
            StringBuilder text = new StringBuilder("{\"callers\":[");
            int n = 0;
            for (Place caller : from) {
                if (n == shown) {
                    break;
                }
                text.append(n++ == 0 ? "" : ",").append(caller.pair());
            }
            text.append("],\"callers_dropped\":").append(from.size() - shown).append(",\"imports\":[");
            n = 0;
            for (Map.Entry<String, Long> one : kept.entrySet()) {
                text.append(n++ == 0 ? "" : ",").append("{\"calls\":").append(Math.min(one.getValue(), MAX_COUNT))
                    .append(",\"name\":\"").append(one.getKey()).append("\"}");
            }
            text.append("],\"imports_dropped\":").append(made.named.size() - kept.size() + made.unnamed.size())
                .append(",\"offset\":").append(Long.toUnsignedString(held.getKey().offset()))
                .append(",\"segment\":").append(held.getKey().segment())
                .append(",\"size\":").append(Math.min(held.getValue().getBody().getNumAddresses(), MAX_COUNT)).append("}");
            line(text.toString());
            written++;
            totalCallers += shown;
            totalImports += kept.size();
        }
        return 0;
    }

    /** The names a line keeps, in name order: the knowledge base's own first, then the others, up to MAX_IMPORTS, so a
        program full of made up names cannot push out the ones that matter. */
    private Map<String, Long> kept(Map<String, Long> named, Set<String> sinks) {
        Map<String, Long> kept = new TreeMap<>();
        for (boolean known : new boolean[] {true, false}) {
            for (Map.Entry<String, Long> one : named.entrySet()) {
                if (sinks.contains(one.getKey()) == known && kept.size() < MAX_IMPORTS) {
                    kept.put(one.getKey(), one.getValue());
                }
            }
        }
        return kept;
    }

    private Place place(Address address) {
        return new Place(spaces.indexOf(address.getAddressSpace()), address.getOffset());
    }

    /** Whether the program can be loaded anywhere. Ghidra says so of an ELF and a PE file; of a Mach-O program it always
        says no, so there the header's own flag is read. */
    private boolean pie() throws Exception {
        if (!MACHO.equals(currentProgram.getExecutableFormat())) {
            return currentProgram.getOptions(Program.PROGRAM_INFO).getBoolean(RelocationTable.RELOCATABLE_PROP_NAME, false);
        }
        FileBytes bytes = currentProgram.getMemory().getAllFileBytes().get(0);
        int flags = 0;
        for (int n = 3; n >= 0; n--) {
            flags = flags << 8 | bytes.getOriginalByte(24 + n) & 0xFF;
        }
        return (flags & MH_PIE) != 0;
    }

    private void line(String text) {
        out.writeBytes((text + "\n").getBytes(StandardCharsets.US_ASCII));
        lines++;
    }
}
