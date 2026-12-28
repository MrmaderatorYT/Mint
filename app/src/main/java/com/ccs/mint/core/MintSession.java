package com.ccs.mint.core;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.Closeable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * An open binary and the analysis derived from it.
 *
 * <p>Holds a handle to native state; {@link #close()} is what releases the file
 * mapping and every analysis structure, so a session must be closed even if
 * nothing went wrong. It is not thread-safe: run analysis on a background thread
 * and read results from one thread at a time.
 *
 * <p>Bulk results are read into caller-supplied arrays rather than returned as
 * object lists. That shape exists because a large library holds several hundred
 * thousand instructions: the UI shows a screenful at a time, and one JNI
 * crossing per screenful is the difference between scrolling smoothly and not.
 */
public final class MintSession implements Closeable {
    // Keep this order aligned with Session::AnalysisPhase across JNI.
    public enum AnalysisPhase {
        IDLE, RESTORING_CACHE, DISCOVERING, FINALIZING, SAVING_CACHE, READY
    }

    private static final AnalysisPhase[] ANALYSIS_PHASES = AnalysisPhase.values();

    /** Bit flags in the {@code flags} column of {@link #functions}. */
    public static final int FLAG_INCOMPLETE = 1;
    public static final int FLAG_HAS_INDIRECT = 1 << 1;
    public static final int FLAG_UNDECODABLE = 1 << 2;

    /** Indices into the array filled by {@link #stats(long[])}. */
    public static final int STAT_INSTRUCTIONS = 0;
    public static final int STAT_FUNCTIONS = 1;
    public static final int STAT_BLOCKS = 2;
    public static final int STAT_EDGES = 3;
    public static final int STAT_INDIRECT_JUMPS = 4;
    public static final int STAT_UNDECODABLE = 5;
    public static final int STAT_INCOMPLETE_FUNCTIONS = 6;
    public static final int STAT_SWEEP_FUNCTIONS = 7;
    // Entry evidence, so an unproved root is countable and not just a function.
    public static final int STAT_PROVEN_ENTRIES = 8;
    public static final int STAT_CANDIDATE_ENTRIES = 9;
    public static final int STAT_SHARED_ENTRIES = 10;
    public static final int STAT_TAIL_EXIT_ENTRIES = 11;
    public static final int STAT_DATA_ENTRIES = 12;
    public static final int STAT_COUNT = 13;

    private long handle;

    private MintSession(long handle) {
        this.handle = handle;
    }

    /** Process-local registry, including explicitly loaded decoder plugins.
     * Does not discover or load any extension library from disk. */
    @NonNull
    public static RawArchitecture[] rawArchitectures() {
        NativeCore.load();
        return RawArchitecture.fromNativeMetadata(nativeRawArchitectures());
    }

    /**
     * Opens a file by path. Only usable for files the app itself owns — anything
     * the user picked arrives as a descriptor, so use {@link #open(ParcelFileDescriptor)}
     * for those.
     */
    @NonNull
    public static MintSession open(@NonNull String path) throws IOException {
        return open(path, null);
    }

    /** The token is borrowed only during parsing, before a handle is available to cancelAnalysis. */
    @NonNull
    public static MintSession open(@NonNull String path, @Nullable AtomicBoolean cancel) throws IOException {
        NativeCore.load();
        long handle = nativeOpenPath(path, cancel);
        if (handle == 0) {
            throw new IOException("could not open " + path);
        }
        return new MintSession(handle);
    }
    @NonNull
    public static MintSession openRaw(String path,String architecture,long base,long entry) throws IOException {
        return openRaw(path, architecture, base, entry, null);
    }

    @NonNull
    public static MintSession openRaw(String path, String architecture, long base, long entry,
                                      @Nullable AtomicBoolean cancel) throws IOException {
        NativeCore.load();
        long handle = nativeOpenRaw(path, architecture, base, entry, cancel);
        if(handle==0)throw new IOException("could not import raw binary");
        return new MintSession(handle);
    }
    public static MintSession openMachO(String path,String architecture)throws IOException {
        return openMachO(path, architecture, null);
    }

    @NonNull
    public static MintSession openMachO(String path, String architecture, @Nullable AtomicBoolean cancel) throws IOException {
        NativeCore.load();
        long handle = nativeOpenMachO(path, architecture, cancel);
        if (handle == 0) throw new IOException("Cannot open selected Mach-O slice");
        return new MintSession(handle);
    }

    /**
     * Opens an already-open file descriptor — how a file chosen through the
     * storage picker arrives, since a SAF document has no path the app may open.
     * Pass {@code ParcelFileDescriptor.getFd()}.
     *
     * <p>Takes an int rather than a {@code ParcelFileDescriptor} so this class
     * stays free of Android types: the engine facade is then exercisable on a
     * desktop JVM, which is where the JNI marshalling gets tested.
     *
     * <p>The descriptor stays owned by the caller. The native side maps it, and
     * the mapping outlives the descriptor being closed.
     */
    @NonNull
    public static MintSession openDescriptor(int fd) throws IOException {
        NativeCore.load();
        long handle = nativeOpenFd(fd);
        if (handle == 0) {
            throw new IOException("could not map the selected file");
        }
        return new MintSession(handle);
    }

    /**
     * Loads and disassembles. Expensive — seconds on a large library — so call it
     * off the main thread.
     */
    public void analyze() {
        checkOpen();
        nativeAnalyze(handle);
    }

    /** Requests a cooperative stop. The native handle remains valid until the
     * worker that is currently using it has returned. */
    public void cancelAnalysis() {
        if (handle != 0) nativeCancel(handle);
    }

    /** On the serial worker, after detaching the stop control from a completed edit. */
    public void finishEditCancellation() {
        checkOpen();
        nativeFinishEditCancellation(handle);
    }

    /** Drop cached renderings on the session worker, keeping the project and edit history. */
    public void trimDerivedMemory() {
        checkOpen();
        nativeTrimDerivedMemory(handle);
    }

    /** Analysis progress from 0 to 100; safe to poll while analyze() runs. */
    public int progress() {
        checkOpen();
        return nativeProgress(handle);
    }

    /** Native phase of initial analysis. Poll while the worker keeps the handle open. */
    public AnalysisPhase analysisPhase() {
        checkOpen();
        int phase = nativeAnalysisPhase(handle);
        return phase >= 0 && phase < ANALYSIS_PHASES.length ? ANALYSIS_PHASES[phase] : AnalysisPhase.IDLE;
    }

    /** Newline-separated {@code key=value} description of the loaded image. */
    @NonNull
    public String imageSummary() {
        checkOpen();
        return nativeImageSummary(handle);
    }

    /**
     * Fills {@code out} with the analysis counters; see the {@code STAT_*}
     * indices. {@code out} must hold at least {@link #STAT_COUNT} elements.
     */
    public void stats(@NonNull long[] out) {
        checkOpen();
        if (out.length < STAT_COUNT) {
            throw new IllegalArgumentException("stats array must hold " + STAT_COUNT);
        }
        nativeStats(handle, out);
    }

    public int functionCount() {
        checkOpen();
        return nativeFunctionCount(handle);
    }

    /**
     * Reads one page of the function list into the given columns, and returns how
     * many rows were written. Every array bounds the page, so the shortest one
     * wins; passing {@code null} for {@code names} skips building the strings,
     * which is worth doing when only the counts are needed.
     */
    public int functions(int offset, int limit, @NonNull long[] entry, @NonNull int[] size,
                        @NonNull int[] blocks, @NonNull int[] instructions,
                        @NonNull int[] flags, @Nullable String[] names) {
        checkOpen();
        return nativeFunctions(handle, offset, limit, entry, size, blocks, instructions,
                flags, names);
    }

    /**
     * Reads one page of the disassembly listing starting at {@code startAddress},
     * and returns how many rows were written. {@code target} holds -1 where an
     * instruction has no statically known branch target.
     */
    public int listing(long startAddress, int limit, @NonNull long[] address,
                       @NonNull int[] size, @NonNull int[] flow, @NonNull long[] target,
                       @Nullable String[] text, @Nullable String[] comment) {
        checkOpen();
        return nativeListing(handle, startAddress, limit, address, size, flow, target,
                text, comment);
    }

    /**
     * The MintIR listing for the function containing {@code address}.
     *
     * <p>Lifted on demand. Only the rendered text stays in a bounded cache.
     */
    @NonNull
    public String functionIr(long address) {
        checkOpen();
        return nativeFunctionIr(handle, address);
    }

    /** SSA-backed pseudo-C for the function containing {@code address}. */
    @NonNull
    public String decompiledC(long address) {
        checkOpen();
        return nativeDecompiledC(handle, address);
    }

    public enum DecompilationStatus {
        COMPLETE, PARTIAL, UNSUPPORTED, BUDGET_EXHAUSTED, ERROR, CANCELLED;

        /** Token contract shared with the native report. Unknown tokens are ERROR. */
        public static DecompilationStatus fromNative(String token) {
            return switch (token) {
                case "complete" -> COMPLETE;
                case "partial" -> PARTIAL;
                case "unsupported" -> UNSUPPORTED;
                case "budget-exhausted" -> BUDGET_EXHAUSTED;
                case "cancelled" -> CANCELLED;
                default -> ERROR;
            };
        }

        /** Token of the native report, for logs and exports. */
        public String token() {
            return switch (this) {
                case COMPLETE -> "complete";
                case PARTIAL -> "partial";
                case UNSUPPORTED -> "unsupported";
                case BUDGET_EXHAUSTED -> "budget-exhausted";
                case CANCELLED -> "cancelled";
                case ERROR -> "error";
            };
        }

        /** complete and partial publish text; the rest do not. */
        public boolean isUsable() {
            return this == COMPLETE || this == PARTIAL;
        }
    }

    /**
     * What a completeness verdict is about: one analysis measured against one
     * support-matrix cell. A status is never a verdict on the whole file.
     */
    public static final class CompletenessScope {
        public final String analysis;
        public final String profile;
        public final String cell;
        public final String contract;

        public CompletenessScope(String analysis, String profile, String cell, String contract) {
            this.analysis = analysis;
            this.profile = profile;
            this.cell = cell;
            this.contract = contract;
        }

        public boolean isListed() {
            return !"unlisted".equals(cell);
        }
    }

    public static final class DecompileDiagnostic {
        public final DecompilationStatus status;
        public final String reason;
        public final String analysis;
        public final String cell;
        @Nullable public final Long address;
        /** End of a verified instruction at this address, exclusive. */
        @Nullable public final Long instructionEnd;
        public final String action;

        private DecompileDiagnostic(String[] view, int index) {
            status = DecompilationStatus.fromNative(view[index]);
            analysis = view[index + 1];
            cell = view[index + 2];
            reason = view[index + 3];
            address = parseAddress(view[index + 4]);
            instructionEnd = parseAddress(view[index + 5]);
            action = view[index + 6];
        }

        @Nullable private static Long parseAddress(String value) {
            return value.isEmpty() ? null : Long.parseUnsignedLong(value, 16);
        }
    }

    public static final class DecompileView {
        public final DecompilationStatus status;
        public final CompletenessScope scope;
        public final String report;
        public final String anchors;
        public final String diagnostic;
        public final List<DecompileDiagnostic> diagnostics;

        private static final int HEADER = 8;
        private static final int DIAGNOSTIC_FIELDS = 7;

        private DecompileView(String[] view) {
            report = view[0];
            anchors = view[1];
            status = DecompilationStatus.fromNative(view[2]);
            diagnostic = view[3];
            scope = new CompletenessScope(view[4], view[5], view[6], view[7]);
            List<DecompileDiagnostic> details = new ArrayList<>();
            for (int index = HEADER; index + DIAGNOSTIC_FIELDS <= view.length; index += DIAGNOSTIC_FIELDS) {
                details.add(new DecompileDiagnostic(view, index));
            }
            diagnostics = Collections.unmodifiableList(details);
        }
    }

    /** Pseudo-C report and listing ranges keyed by output line. */
    @NonNull
    public String[] decompileView(long address) {
        DecompileView view = decompileResult(address);
        return new String[]{view.report, view.anchors};
    }

    /** Native outcome, diagnostics, and text with its corresponding listing anchors. */
    @NonNull
    public DecompileView decompileResult(long address) {
        checkOpen();
        return new DecompileView(nativeDecompileView(handle, address));
    }

    /** Compact CFG rows: {@code blockId start end successorId...}. */
    @NonNull
    public String cfg(long address) {
        checkOpen();
        return nativeFunctionCfg(handle, address);
    }

    /** Schema version of {@link #exportJson()}; bumped when a field changes meaning. */
    public static final int JSON_SCHEMA = 1;

    /**
     * The analysis as JSON — functions, sizes, block and instruction counts, and the
     * call edges between them, for a tool outside Mint to read.
     *
     * <p>The document carries its own {@code schema} field. A consumer that checks it
     * can refuse a file it does not understand rather than misreading one.
     */
    @NonNull
    public String exportJson() {
        checkOpen();
        return nativeExportJson(handle);
    }

    /**
     * Who calls the function containing {@code address}, with the address of each
     * call site, and what it calls. Direct calls only.
     */
    @NonNull
    public String xrefs(long address) {
        checkOpen();
        return nativeXrefs(handle, address);
    }

    /**
     * Printable strings in the image with their addresses, grouped by segment. Pass
     * a function's address to list only what that function refers to, or 0 for the
     * whole image.
     */
    @NonNull
    public String strings(long functionAddress) {
        checkOpen();
        return nativeStrings(handle, functionAddress);
    }

    /**
     * The program as a C header — one prototype per function, taken from the same
     * emitter that writes the bodies. Expensive the first time (it decompiles), and
     * cached afterwards.
     */
    @NonNull
    public String programPrototypes() {
        checkOpen();
        return nativeProgramPrototypes(handle);
    }

    /**
     * Lifter coverage across the program: how much became real IR rather than
     * intrinsics, and which opcodes account for the rest. Expensive the first time —
     * it lifts the program — and cached afterwards, so call it off the main thread.
     */
    @NonNull
    public String programCoverage() {
        checkOpen();
        return nativeProgramCoverage(handle);
    }

    /** Which functions write the most, program-wide. Shares the pass with {@link #programCoverage()}. */
    @NonNull
    public String programWrites() {
        checkOpen();
        return nativeProgramWrites(handle);
    }

    /**
     * A map of the memory the function containing {@code address} writes: every
     * store placed against a base and a byte offset, with a density bar per slot.
     *
     * <p>Answers what a function modifies, which is what separates a pure helper
     * from something with side effects. Counts are static — a store inside a loop
     * counts once, because this reads the code rather than running it.
     */
    @NonNull
    public String writeMap(long address) {
        checkOpen();
        return nativeWriteMap(handle, address);
    }

    /**
     * The program's call graph as {@code index entry calleeIndex...} rows, one per
     * function, where every index is a position in the list {@link #functions} pages
     * out. Direct calls only — an indirect call is left out rather than guessed.
     *
     * <p>Whole-program, so it is a single crossing rather than a paged one: the text
     * is a few hundred kilobytes for a large library, which is cheaper to move once
     * than to assemble from thousands of per-function queries.
     */
    @NonNull
    public String callGraph() {
        checkOpen();
        return nativeCallGraph(handle);
    }

    /**
     * Structural problems found while loading and analysing, newline-separated.
     * Worth showing: a library whose section table disagrees with its program
     * headers has usually been through a protector.
     */
    @NonNull
    public String warnings() {
        checkOpen();
        return nativeWarnings(handle);
    }

    /**
     * The recovery policy for this project, one line: what is kept from the last
     * published revision, which unfinished save/cache files of a dead process are
     * ignored, and that undo history does not survive a process.
     */
    @NonNull
    public String recoveryText() {
        checkOpen();
        return nativeRecoveryText(handle);
    }

    public boolean isOpen() {
        return handle != 0;
    }

    @Override
    public void close() {
        if (handle != 0) {
            nativeClose(handle);
            handle = 0;
        }
    }

    private void checkOpen() {
        if (handle == 0) {
            throw new IllegalStateException("session is closed");
        }
    }

    /** Calls must use the workspace's serial worker, as with analysis/listing. */
    public void attachProject(String path) { attachProject(path, null); }
    public void attachProject(String path, @Nullable AtomicBoolean cancel) {
        checkOpen();
        nativeProject(handle, path, cancel);
    }
    public void edit(long address,String kind,String value) { checkOpen(); nativeEdit(handle,address,kind,value); }
    public String annotation(long address,String kind) { checkOpen(); return nativeAnnotation(handle,address,kind); }
    public void undoEdit(boolean redo) { checkOpen(); nativeUndo(handle,redo); }
    /**
     * Commits related records as one undo step and one commit point.
     *
     * Records are separated by `;` or a newline, each `<address> <kind> [value]`;
     * `#` starts a comment. One undo reverses all of them, so an edit that only
     * makes sense as a whole — a prototype and the type it needs, a patch and the
     * function boundary that gives it a body — never leaves half applied.
     */
    public void editBatch(String spec) { checkOpen(); nativeEditBatch(handle,spec); }
    /** Undo steps available here. History is session-only and empty after a reopen. */
    public int undoDepth() { checkOpen(); return nativeHistoryDepth(handle,false); }
    public int redoDepth() { checkOpen(); return nativeHistoryDepth(handle,true); }
    public long programRevision() { checkOpen(); return nativeProgramRevision(handle); }
    public long canonicalAddress(long address) { checkOpen(); return nativeCanonicalAddress(handle, address); }
    public String architectureAt(long address) { checkOpen(); return nativeArchitectureAt(handle, address); }
    /** Zero for data, unknown bytes or an address inside an instruction. */
    public int instructionWidth(long address) { checkOpen(); return nativeInstructionWidth(handle, address); }
    /** Entry and half-open extent of the analyzed function owning this address. */
    @Nullable
    public long[] functionRangeAt(long address) { checkOpen(); return nativeFunctionRangeAt(handle, address); }
    public String patchReviewBytes(long address, int length) {
        checkOpen();
        return nativePatchReviewBytes(handle, address, length);
    }
    public String search(String query) { return search(query, null); }
    public String search(String query, @Nullable AtomicBoolean cancel) {
        checkOpen();
        return nativeSearch(handle, query, cancel);
    }
    public String references(long address) { checkOpen(); return nativeReferences(handle,address); }
    public String types() { checkOpen(); return nativeProgramInfo(handle,0,0); }
    public String memoryBlocks() { checkOpen(); return nativeProgramInfo(handle,1,0); }
    public String provenance(long address) { checkOpen(); return nativeProgramInfo(handle,2,address); }
    public String cxxMetadata() { checkOpen(); return nativeProgramInfo(handle,3,0); }
    public String debugInfo() { checkOpen(); return nativeProgramInfo(handle,4,0); }
    public String sourceLocation(long address) { checkOpen(); return nativeProgramInfo(handle,5,address); }
    /** Every source place for an address; see {@link SourcePlace#parse}. */
    public String sourceNavigation(long address) { checkOpen(); return nativeProgramInfo(handle,8,address); }
    /** Sections, symbols, bookmarks and types as rows; see {@link ProgramOutline#parse}. */
    public String outline() { checkOpen(); return nativeProgramInfo(handle,9,0); }
    /** What refers to each function entry; see {@link EntryReferences#parse}. */
    public String entryReferences() { checkOpen(); return nativeProgramInfo(handle,10,0); }
    /** Where a listing has to start to show up to {@code rows} rows before the one at {@code address}. */
    public long listingStartBefore(long address, int rows) { checkOpen(); return nativeListingStartBefore(handle, address, rows); }
    /** Maps a recorded path prefix to a folder that the user chose. An empty folder removes the rule. */
    public void setSourceRoot(@NonNull String from, @NonNull String folder) { checkOpen(); nativeSetSourceRoot(handle,from,folder); }
    public String typesCHeader() { checkOpen();return nativeProgramInfo(handle,6,0); }
    public String interproceduralPrototypes() {checkOpen();return nativeProgramInfo(handle,7,0);}
    public String locals(long function) {checkOpen();return nativePower(handle,"local-list","","",function,0,false);}
    /** Layouts seen through pointers: identity, pointer, type name, declaration or "withheld", notes. */
    public String layouts(long function) {checkOpen();return nativePower(handle,"layout-list","","",function,0,false);}
    /** Adds the suggested type and types the pointer with it, as one edit. */
    public void acceptLayout(long function,@NonNull String identity,@NonNull String name) {
        checkOpen();nativePower(handle,"layout-accept",identity,name,function,0,false);
    }
    public String abi(long function) {checkOpen();return nativePower(handle,"abi","","",function,0,false);}
    public String importDebug(String path,boolean allowUnverified) {checkOpen();return nativePower(handle,"debug-import",path,"",0,0,allowUnverified);}
    public void editLocal(long function,String identity,String name,String type) {
        checkOpen();if(identity==null || name==null || type==null || name.indexOf('\n')>=0 || type.indexOf('\n')>=0)
            throw new IllegalArgumentException("Invalid local-variable edit");
        nativePower(handle,"local-edit",identity,name+'\n'+type,function,0,false);
    }
    public String importLibrary(String text,boolean signatures) {checkOpen();return nativePower(handle,"library-import",text,"",0,0,signatures);}
    public String signatureLibrary() {checkOpen();return nativePower(handle,"library-signatures","","",0,0,false);}
    public String runScript(String source,boolean allowEdits) { return runScript(source, allowEdits, null); }
    public String runScript(String source, boolean allowEdits, java.util.concurrent.atomic.AtomicBoolean cancelToken) {
        checkOpen();
        return nativeScript(handle, source, allowEdits, cancelToken);
    }
    public String assemble(long address,String source,boolean apply) { checkOpen(); return nativeAssemble(handle,address,source,apply); }
    public String loadPlugin(String path,boolean trustNativeCode) {checkOpen();return nativePower(handle,"plugin-load",path,"",0,0,trustNativeCode);}
    /** Descriptor is borrowed. Call only in a verified isolated worker, or with explicit native-code trust. */
    public String loadPluginDescriptor(int fd) {checkOpen();if(fd<0)throw new IllegalArgumentException("Invalid plugin descriptor");return nativePower(handle,"plugin-load-fd","","",fd,0,true);}
    public String pluginCommands() {checkOpen();return nativePower(handle,"plugin-list","","",0,0,false);}
    /** Revokes one loaded plugin again, or forgets a preview of it. */
    public String unloadPlugin(String id) {checkOpen();if(id==null||id.isEmpty())throw new IllegalArgumentException("Missing plugin ID");return nativePower(handle,"plugin-unload",id,"",0,0,false);}
    public String runPlugin(String command,String arguments,boolean allowEdits) {checkOpen();return nativePower(handle,"plugin-run",command,arguments,0,0,allowEdits);}
    public String connectDebugger(String host,int port,boolean dap,boolean allowRemote) {checkOpen();return nativePower(handle,"debug-connect",host,dap?"dap":"rsp",0,port,allowRemote);}
    public String debugger(String operation,long address,long value) {checkOpen();return nativePower(handle,"debug",operation,"",address,value,false);}
    public String openComparison(String input,String project,boolean sameRawMapping) {checkOpen();return nativePower(handle,sameRawMapping?"compare-open-raw":"compare-open",input,project,0,0,false);}
    public String openComparisonMachO(String input,String project){checkOpen();return nativePower(handle,"compare-open-macho",input,project,0,0,false);}
    public String comparison(String operation,long source,long target,String path) {checkOpen();return nativePower(handle,"compare",operation,path,source,target,false);}
    public void defineType(String declaration) { checkOpen(); nativeType(handle,declaration,false); }
    public void eraseType(String name) { checkOpen(); nativeType(handle,name,true); }
    public void reanalyze() { checkOpen(); nativeReanalyze(handle); }
    /** Drops the rebuildable analysis cache; the next analysis is a full one. */
    public void discardDerivedCache() { checkOpen(); nativeDiscardDerivedCache(handle); }
    public void exportPatchedCopy(String newPath) throws IOException { checkOpen(); nativeExportPatched(handle,newPath); }
    private static native long nativeOpenRaw(String path,String arch,long base,long entry, AtomicBoolean cancel);
    private static native long nativeOpenMachO(String path,String architecture, AtomicBoolean cancel);
    private static native String[] nativeRawArchitectures();
    private static native String nativeProgramInfo(long handle,int kind,long address);
    private static native void nativeSetSourceRoot(long handle,String from,String folder);
    private static native String nativeScript(long handle,String source,boolean allowEdits,java.util.concurrent.atomic.AtomicBoolean cancelToken);
    private static native String nativeAssemble(long handle,long address,String source,boolean apply);
    private static native String nativePower(long handle,String operation,String text,String arguments,long address,long value,boolean flag);
    private static native void nativeType(long handle,String declaration,boolean erase);
    private static native void nativeReanalyze(long handle);
    private static native void nativeDiscardDerivedCache(long handle);
    private static native void nativeExportPatched(long handle,String path);
    private static native void nativeProject(long handle,String path, AtomicBoolean cancel);
    private static native void nativeEdit(long handle,long address,String kind,String value);
    private static native void nativeEditBatch(long handle,String spec);
    private static native String nativeAnnotation(long handle,long address,String kind);
    private static native void nativeUndo(long handle,boolean redo);
    private static native int nativeHistoryDepth(long handle,boolean redo);
    private static native long nativeProgramRevision(long handle);
    private static native long nativeListingStartBefore(long handle,long address,int rows);
    private static native long nativeCanonicalAddress(long handle,long address);
    private static native String nativeArchitectureAt(long handle,long address);
    private static native int nativeInstructionWidth(long handle,long address);
    private static native long[] nativeFunctionRangeAt(long handle,long address);
    private static native String nativePatchReviewBytes(long handle,long address,int length);
    private static native String nativeSearch(long handle,String query, AtomicBoolean cancel);
    private static native String nativeReferences(long handle,long address);
    private static native long nativeOpenPath(String path, AtomicBoolean cancel);

    private static native long nativeOpenFd(int fd);

    private static native void nativeClose(long handle);

    private static native boolean nativeAnalyze(long handle);

    private static native void nativeFinishEditCancellation(long handle);
    private static native void nativeTrimDerivedMemory(long handle);
    private static native void nativeCancel(long handle);

    private static native int nativeProgress(long handle);

    private static native int nativeAnalysisPhase(long handle);

    private static native String nativeImageSummary(long handle);

    private static native int nativeStats(long handle, long[] out);

    private static native int nativeFunctionCount(long handle);

    private static native int nativeFunctions(long handle, int offset, int limit,
                                              long[] entry, int[] size, int[] blocks,
                                              int[] instructions, int[] flags,
                                              String[] names);

    private static native int nativeListing(long handle, long startAddress, int limit,
                                            long[] address, int[] size, int[] flow,
                                            long[] target, String[] text,
                                            String[] comment);

    private static native String nativeFunctionIr(long handle, long address);

    private static native String nativeDecompiledC(long handle, long address);
    private static native String[] nativeDecompileView(long handle, long address);

    private static native String nativeFunctionCfg(long handle, long address);

    private static native String nativeExportJson(long handle);

    private static native String nativeXrefs(long handle, long address);

    private static native String nativeStrings(long handle, long functionAddress);

    private static native String nativeProgramPrototypes(long handle);

    private static native String nativeProgramCoverage(long handle);

    private static native String nativeProgramWrites(long handle);

    private static native String nativeWriteMap(long handle, long address);

    private static native String nativeCallGraph(long handle);

    private static native String nativeWarnings(long handle);
    private static native String nativeRecoveryText(long handle);}
