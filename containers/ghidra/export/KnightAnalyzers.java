// Turns each of Ghidra's analyzers on or off by name before the analysis runs, from analyzers.txt beside this script.
// Its word `contents` is on for the action of that name alone. An analyzer the list does not name is turned off, so a new release of Ghidra, whose defaults move, cannot add one
// unseen. An analyzer's own settings keep the release's values. It prints two counts and nothing of the binary.
//
// Then it listens. Ghidra writes an analyzer that crashed to its log, goes on with the next one and calls the analysis a
// success (AutoAnalysisManager), so nothing else would say that a part of the file was not looked at. The mark `clean` in
// the call's folder is taken away at the first error, and KnightExport.java says in_part without it. It is taken away and
// not made, since a file that fills /tmp could keep a new one from being written.
//
// The import is over before any script runs, so what went wrong there is read back from Ghidra's log: a line of the level
// ERROR takes the mark away too, and what the loader had to say, which an honest file has some of, is counted for the header.
// @category Knight

import java.io.BufferedReader;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Log4jErrorLogger;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

public class KnightAnalyzers extends HeadlessScript {
    private static final Pattern ERROR = Pattern.compile("[0-9-]{10} [0-9:]{8} ERROR ");

    /** Ghidra's own logger, which takes the mark away before it writes an error down. */
    private static final class Listening extends Log4jErrorLogger {
        private final Path clean;

        Listening(Path clean) {
            this.clean = clean;
        }

        private void heard() {
            try {
                Files.deleteIfExists(clean);
            }
            catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }

        @Override
        public void error(Object originator, Object message) {
            heard();
            super.error(originator, message);
        }

        @Override
        public void error(Object originator, Object message, Throwable throwable) {
            heard();
            super.error(originator, message, throwable);
        }
    }

    /** Whether a name of the analysis options is a setting: what stands before one of its dots is a switch. A name with a
        dot and no such switch would be an analyzer of its own, and is turned on or off as one. */
    private static boolean setting(String name, Set<String> names) {
        for (int dot = name.indexOf('.'); dot >= 0; dot = name.indexOf('.', dot + 1)) {
            if (names.contains(name.substring(0, dot))) {
                return true;
            }
        }
        return false;
    }

    /** How many lines the loader's messages take in Ghidra's log. Every line after their first counts, so no text of the
        file can end the count early. An ERROR, or a log so long that Ghidra began a second file, takes the mark away. */
    private static long imported(Path work) throws IOException {
        List<Path> logs = new ArrayList<>();
        try (DirectoryStream<Path> found = Files.newDirectoryStream(work, "ghidra.log*")) {
            found.forEach(logs::add);
        }
        boolean several = logs.size() > 1;
        boolean loaded = several;
        boolean failed = several;
        long lines = 0;
        for (Path log : logs) {
            boolean began = several;
            try (BufferedReader read = Files.newBufferedReader(log, StandardCharsets.ISO_8859_1)) {
                for (String line = read.readLine(); line != null; line = read.readLine()) {
                    lines += began && !line.isBlank() ? 1 : 0;
                    began |= line.contains("(ProgramLoader) Additional info:");
                    loaded |= line.contains("(ProgramLoader) Using Loader: ");
                    failed |= ERROR.matcher(line).lookingAt();
                }
            }
        }
        if (!loaded) {
            throw new IllegalStateException("Ghidra's log does not hold the import, so nothing can be said of it");
        }
        if (failed) {
            Files.deleteIfExists(work.resolve("clean"));
        }
        return lines;
    }

    @Override
    public void run() throws Exception {
        Set<String> wanted = new HashSet<>();
        for (String line : Files.readAllLines(sourceFile.getParentFile().getFile(false).toPath().resolve("analyzers.txt"), StandardCharsets.US_ASCII)) {
            String word = line.substring(0, line.indexOf(' '));
            if (word.equals("on") || word.equals(getScriptArgs()[1])) {
                wanted.add(line.substring(word.length() + 1));
            }
        }
        Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
        int on = 0;
        int off = 0;
        Set<String> names = getCurrentAnalysisOptionsAndValues(currentProgram).keySet();
        for (String name : names) {
            // An analyzer's switch is named after it; its settings are named after it and a dot.
            if (setting(name, names) || options.getType(name) != OptionType.BOOLEAN_TYPE) {
                continue;
            }
            boolean run = wanted.contains(name);
            setAnalysisOption(currentProgram, name, run ? "true" : "false");
            on += run ? 1 : 0;
            off += run ? 0 : 1;
        }
        System.err.println(String.format("knight-analyzers on=%d off=%d", on, off));
        Path work = Path.of(getScriptArgs()[0]);
        if (Files.exists(work.resolve("prepared"))) {
            // A second program out of one file: the entry reads this mark first, whatever else the call left.
            Files.createFile(work.resolve("several"));
            return;
        }
        Files.createFile(work.resolve("clean"));
        Msg.setErrorLogger(new Listening(work.resolve("clean")));
        Files.writeString(work.resolve("prepared"), Long.toString(imported(work)));
    }
}
