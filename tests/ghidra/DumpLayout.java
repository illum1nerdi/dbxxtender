// Prints the memory layout of the imported program and the bytes at given addresses, for
// tests/ghidra/test_ghidra.py. Arguments: hex addresses. Output lines (prefixed DBXX so they
// can be picked out of Ghidra's log):
//   DBXX BLOCK <name> <start> <end> <initialized>
//   DBXX BYTES <address> <hex of 16 bytes>
//   DBXX FUNC <address> <name of the function that starts there, or ->
//@category dbxxtender
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;

public class DumpLayout extends GhidraScript {
    @Override
    protected void run() throws Exception {
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            println(String.format("DBXX BLOCK %s %s %s %s", block.getName(), block.getStart(), block.getEnd(),
                block.isInitialized()));
        }
        for (String arg : getScriptArgs()) {
            Address address = currentProgram.getAddressFactory().getDefaultAddressSpace()
                .getAddress(Long.parseLong(arg, 16));
            byte[] bytes = new byte[16];
            currentProgram.getMemory().getBytes(address, bytes);
            StringBuilder hex = new StringBuilder();
            for (byte b : bytes) {
                hex.append(String.format("%02x", b & 0xff));
            }
            println("DBXX BYTES " + arg + " " + hex);
            Function function = getFunctionAt(address);
            println("DBXX FUNC " + arg + " " + (function == null ? "-" : function.getName()));
        }
    }
}
