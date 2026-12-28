// Static QA-04 reference. Only raw images need a declared entry point.
//@category Mint
import java.nio.file.*;
import java.util.*;
import com.google.gson.Gson;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;

public class MintCorpus extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        Path out = Path.of(args[1]);
        String id = currentProgram.getName().split("\\.")[0];
        String[] parts = Files.readString(out.resolve(id + ".query")).trim().split(" ");
        long entry = Long.parseLong(parts[0]);
        long focus = Long.parseLong(parts[1]);
        // Android PIEs have a zero-based first PT_LOAD. Other files retain
        // their preferred address. Raw images use the declared load base.
        long slide = parts[2].equals("pie") ? currentProgram.getImageBase().getOffset() : 0;
        if (args[0].equals("raw-entry")) {
            Address start = toAddr(entry);
            disassemble(start);
            if (getFunctionAt(start) == null) {
                createFunction(start, "raw_entry");
            }
            return;
        }
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("index", Integer.valueOf(id.substring(1)));
        row.put("binary_sha256", currentProgram.getExecutableSHA256());
        row.put("language", currentProgram.getLanguageID().toString());
        row.put("compiler", currentProgram.getCompilerSpec().getCompilerSpecID().toString());
        row.put("format", currentProgram.getExecutableFormat());
        row.put("slide", slide);
        row.put("functions", currentProgram.getFunctionManager().getFunctionCount());
        row.put("address", focus);
        Address address = toAddr(focus + slide);
        Function fn = getFunctionAt(address);
        row.put("found", fn != null);
        if (fn != null) {
            row.put("name", fn.getName());
            row.put("size", fn.getBody().getNumAddresses());
            List<Long> starts = new ArrayList<>();
            List<List<Long>> edges = new ArrayList<>();
            Set<Long> calls = new TreeSet<>();
            InstructionIterator instructions = currentProgram.getListing().getInstructions(fn.getBody(), true);
            for (Instruction ins : instructions) {
                long pc = ins.getAddress().getOffset() - slide;
                starts.add(pc);
                for (Address dest : ins.getFlows()) {
                    if (!dest.isMemoryAddress()) continue;
                    long to = dest.getOffset() - slide;
                    if (ins.getFlowType().isCall()) calls.add(to);
                    if (ins.getFlowType().isJump() && fn.getBody().contains(dest)
                            && to != pc + ins.getLength()) {
                        edges.add(List.of(pc, to));
                    }
                }
            }
            row.put("starts", starts);
            row.put("edges", edges);
            row.put("calls", calls);
            DecompInterface decompiler = new DecompInterface();
            try {
                if (!decompiler.openProgram(currentProgram)) {
                    throw new IllegalStateException(decompiler.getLastMessage());
                }
                var result = decompiler.decompileFunction(fn, 30, monitor);
                var body = result.getDecompiledFunction();
                boolean ok = result.decompileCompleted() && body != null && !body.getC().isBlank();
                row.put("decompiled", ok);
                if (ok) Files.writeString(out.resolve(id + ".c"), body.getC());
                row.put("message", result.getErrorMessage());
            } finally {
                decompiler.dispose();
            }
        }
        Files.writeString(out.resolve(id + ".json"), new Gson().toJson(row));
    }
}
