// Mark code coverage from a dbxxtender trace (`python3 -m dbxxtender trace ... --out trace.json`).
// Every function with executed instructions gets a "dbxxtender coverage" bookmark at its entry
// ("<covered>/<total> instructions, <n> executions"), and in the GUI the executed instructions
// get a background colour. Addresses must be the ones Ghidra shows (record LE programs with --le).
// It prints one line per function, covered or not:
//   DBXX COVER <entry hex> <name> <covered instructions> <total instructions> <executions>
// and, when a second argument is given, writes the same lines (without "DBXX COVER ") there.
// Headless: analyzeHeadless <project> <name> -process <program> -noanalysis
//           -scriptPath <dbxxtender>/ghidra_scripts -postScript MarkCoverage.java <trace.json> [report]
// In the GUI it asks for the trace file.
//@category dbxxtender
import java.awt.Color;
import java.io.File;
import java.io.FileReader;
import java.io.PrintWriter;
import java.io.Reader;
import java.util.HashMap;
import java.util.Map;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.plugin.core.colorizer.ColorizingService;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class MarkCoverage extends GhidraScript {
    private static final String CATEGORY = "dbxxtender coverage";

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        File in = args.length > 0 ? new File(args[0]) : askFile("dbxxtender trace JSON", "Load");
        JsonObject root;
        try (Reader reader = new FileReader(in)) {
            root = JsonParser.parseReader(reader).getAsJsonObject();
        }
        if (!root.has("format") || !"dbxxtender-trace".equals(root.get("format").getAsString())) {
            throw new IllegalArgumentException(in + " is not a dbxxtender trace");
        }

        Map<Address, Long> counts = new HashMap<>();
        AddressSet executed = new AddressSet();
        int skipped = 0;
        for (JsonElement element : root.getAsJsonArray("addresses")) {
            JsonObject entry = element.getAsJsonObject();
            Address address = toAddr(entry.get("address").getAsLong());
            if (address == null || !currentProgram.getMemory().contains(address)) {
                skipped++;
                continue;
            }
            counts.put(address, entry.get("count").getAsLong());
            executed.add(address);
        }

        ColorizingService colorizer = state.getTool() == null ? null
            : state.getTool().getService(ColorizingService.class);
        if (colorizer != null) {
            colorizer.setBackgroundColor(executed, new Color(0xB8, 0xE6, 0xB8));
        }

        PrintWriter report = args.length > 1 ? new PrintWriter(new File(args[1])) : null;
        int covered = 0, total = 0;
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            if (function.isExternal() || function.getEntryPoint().getAddressSpace().isOverlaySpace()) {
                continue;
            }
            int instructions = 0, hit = 0;
            long executions = 0;
            InstructionIterator it = currentProgram.getListing().getInstructions(function.getBody(), true);
            while (it.hasNext()) {
                Instruction instruction = it.next();
                instructions++;
                Long n = counts.get(instruction.getAddress());
                if (n != null) {
                    hit++;
                    executions += n;
                }
            }
            total++;
            if (hit > 0) {
                covered++;
                currentProgram.getBookmarkManager().setBookmark(function.getEntryPoint(), "Note", CATEGORY,
                    String.format("%d/%d instructions, %d executions", hit, instructions, executions));
            }
            String line = String.format("%08x %s %d %d %d", function.getEntryPoint().getOffset(),
                function.getName().replaceAll("\\s+", "_"), hit, instructions, executions);
            println("DBXX COVER " + line);
            if (report != null) {
                report.println(line);
            }
        }
        if (report != null) {
            report.close();
        }
        println(String.format("DBXX COVERAGE %d of %d functions executed; %d addresses outside the program",
            covered, total, skipped));
    }
}
