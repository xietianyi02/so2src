// Export only the entry points requested by the workbench, keyed by original ELF VA.
//@category So2src
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Base64;
import java.util.concurrent.*;
import ghidra.app.decompiler.*;
import ghidra.app.plugin.core.analysis.DWARFAnalyzer;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;

public class So2srcExport extends GhidraScript {
    private Address entryPoint(long offset) throws IOException {
        Memory memory = currentProgram.getMemory();
        Address entry = null;
        for (Address candidate : memory.locateAddressesForFileOffset(offset)) {
            if (!memory.getBlock(candidate).isExecute()) continue;
            if (entry != null && !entry.equals(candidate))
                throw new IOException("ambiguous executable mapping");
            entry = candidate;
        }
        if (entry == null) throw new IOException("unmapped file offset");
        return entry;
    }

    private static String row(String address, String status, long start, String text) {
        long millis = (System.nanoTime() - start) / 1000000;
        return address + "\t" + status + "\t" + millis + "\t" +
            Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    private String render(DecompInterface engine, String address, Function fn) {
        long start = System.nanoTime();
        try {
            DecompileResults result = engine.decompileFunction(fn, 60, monitor);
            if (!result.decompileCompleted()) throw new IOException(result.getErrorMessage());
            DecompiledFunction rendered = result.getDecompiledFunction();
            if (rendered == null) throw new IOException("no C output");
            String text = rendered.getC();
            if (text == null || text.isBlank()) throw new IOException("empty decompilation");
            return row(address, "ok", start, text);
        } catch (Exception e) {
            return row(address, "error", start, e.toString());
        }
    }

    private static void write(BufferedWriter out, String line) throws IOException {
        out.write(line);
        out.newLine();
        out.flush();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 1 && args[0].equals("without-dwarf")) {
            // Pre-script for a distinct, disposable second import only.
            if (DWARFAnalyzer.isAlreadyImported(currentProgram))
                throw new IOException("DWARF already present in retry project");
            setAnalysisOption(currentProgram, "DWARF", "false");
            if (!"false".equalsIgnoreCase(getCurrentAnalysisOptionsAndValues(currentProgram).get("DWARF")))
                throw new IOException("Cannot disable DWARF for retry");
            return;
        }
        int lanes = Integer.parseInt(args[2]);
        BlockingQueue<DecompInterface> engines = new ArrayBlockingQueue<>(lanes);
        ExecutorService pool = Executors.newFixedThreadPool(lanes);
        CompletionService<String> done = new ExecutorCompletionService<>(pool);
        try (BufferedReader targets = Files.newBufferedReader(Path.of(args[0]));
             BufferedWriter out = Files.newBufferedWriter(Path.of(args[1]))) {
            for (int i = 0; i < lanes; i++) {
                DecompInterface engine = new DecompInterface();
                engine.toggleCCode(true);
                engine.toggleSyntaxTree(true);
                if (!engine.openProgram(currentProgram)) {
                    String message = engine.getLastMessage();
                    engine.dispose();
                    if (engines.isEmpty()) throw new IOException(message);
                    lanes = engines.size();
                    break;
                }
                engines.add(engine);
            }
            int pending = 0;
            int reported = 0;
            String line;
            while ((line = targets.readLine()) != null) {
                monitor.checkCancelled();
                String[] fields = line.split("\t");
                if (fields[2].equals("0")) continue;
                long start = System.nanoTime();
                Address entry;
                Function fn;
                boolean create;
                try {
                    entry = entryPoint(Long.parseLong(fields[1]));
                    fn = getFunctionAt(entry);
                    create = fn == null && getFunctionContaining(entry) == null;
                } catch (Exception e) {
                    write(out, row(fields[0], "error", start, e.toString()));
                    continue;
                }
                if (create) {
                    // Only the script thread mutates the program, between read-only waves.
                    while (pending > 0) {
                        write(out, done.take().get());
                        pending--;
                    }
                    if (reported != 0) {
                        write(out, "@pool\t" + lanes + "\t0");
                        reported = 0;
                    }
                    try {
                        if (getInstructionAt(entry) == null) disassemble(entry);
                        fn = createFunction(entry, null);
                    } catch (Exception e) {
                        write(out, row(fields[0], "error", start, e.toString()));
                        continue;
                    }
                }
                if (fn == null || !fn.getEntryPoint().equals(entry)) {
                    write(out, row(fields[0], "error", start, "no function at exact entry"));
                    continue;
                }
                Function target = fn;
                done.submit(() -> {
                    DecompInterface engine = engines.take();
                    try {
                        return render(engine, fields[0], target);
                    } finally {
                        engines.add(engine);
                    }
                });
                pending++;
                if (pending != reported) {
                    write(out, "@pool\t" + lanes + "\t" + pending);
                    reported = pending;
                }
                if (pending == lanes) {
                    write(out, done.take().get());
                    pending--;
                }
            }
            while (pending > 0) {
                write(out, "@pool\t" + lanes + "\t" + pending);
                write(out, done.take().get());
                pending--;
            }
        } finally {
            pool.shutdownNow();
            while (!pool.awaitTermination(1, TimeUnit.SECONDS)) {
                // Never dispose a native decompiler while its worker is still using it.
            }
            for (DecompInterface engine : engines) engine.dispose();
        }
    }
}
