// Export the current program's symbols for dbxxtender (`--symbols`), one per line:
//   <hex address> <name> [size]
// Functions get their body size, defined data its length; other primary labels have no size.
// Overlay blocks (such as the raw-file `.image` view LE loaders add) are skipped.
// Headless: analyzeHeadless <project> <name> -process <program> -noanalysis
//           -scriptPath <dbxxtender>/ghidra_scripts -postScript ExportSymbols.java <output file>
// In the GUI it asks for the output file.
//@category dbxxtender
import java.io.File;
import java.io.PrintWriter;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;

public class ExportSymbols extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        File out = args.length > 0 ? new File(args[0]) : askFile("dbxxtender symbol file", "Export");
        Map<Long, String> lines = new TreeMap<>();
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            if (function.isExternal() || function.getEntryPoint().getAddressSpace().isOverlaySpace()) {
                continue;
            }
            long start = function.getEntryPoint().getOffset();
            lines.put(start, String.format("%08x %s %d", start, clean(function.getName()),
                function.getBody().getNumAddresses()));
        }
        SymbolIterator symbols = currentProgram.getSymbolTable().getPrimarySymbolIterator(true);
        while (symbols.hasNext()) {
            Symbol symbol = symbols.next();
            if (symbol.isExternal() || symbol.getSymbolType() != SymbolType.LABEL
                || !symbol.getAddress().isMemoryAddress()
                || symbol.getAddress().getAddressSpace().isOverlaySpace()) {
                continue;
            }
            long start = symbol.getAddress().getOffset();
            if (lines.containsKey(start)) {
                continue;
            }
            Data data = getDataAt(symbol.getAddress());
            String size = data != null && data.isDefined() ? " " + data.getLength() : "";
            lines.put(start, String.format("%08x %s%s", start, clean(symbol.getName()), size));
        }
        try (PrintWriter writer = new PrintWriter(out, "UTF-8")) {
            writer.println("# dbxxtender symbols exported from Ghidra: " + currentProgram.getName());
            for (String line : lines.values()) {
                writer.println(line);
            }
        }
        println("ExportSymbols: wrote " + lines.size() + " symbols to " + out);
    }

    private static String clean(String name) {
        return name.replaceAll("\\s+", "_");
    }
}
