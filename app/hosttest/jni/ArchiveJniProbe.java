import com.ccs.mint.core.MintSession;
import com.ccs.mint.core.NativeCore;
import com.ccs.mint.ui.ProjectArchive;
import com.ccs.mint.ui.RawImportConfig;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/** Real portable archive + native Program integration. All writable files live
 * in this probe's newly owned temporary directory; fixture inputs are read-only.
 * No Android runtime, target execution, debugger or network connection is used. */
public final class ArchiveJniProbe {
    private static int checks;
    private static void check(boolean valid,String description) {
        checks++;
        if(!valid)throw new AssertionError(description);
        System.out.println("  ok   "+description);
    }
    private static String sha(byte[] bytes)throws Exception {
        byte[] digest=MessageDigest.getInstance("SHA-256").digest(bytes);StringBuilder text=new StringBuilder();
        for(byte value:digest)text.append(String.format(java.util.Locale.ROOT,"%02x",value&255));return text.toString();
    }
    private static long functionNamed(MintSession session,String name) {
        for(int offset=0;offset<65536;offset+=256) {
            long[] addresses=new long[256];String[] names=new String[256];int count=session.functions(offset,256,addresses,new int[256],new int[256],new int[256],new int[256],names);
            for(int i=0;i<count;i++)if(name.equals(names[i]))return addresses[i];
            if(count<256)break;
        }
        throw new AssertionError("Fixture function not found: "+name);
    }
    private static MintSession open(Path directory,ProjectArchive.Metadata metadata)throws IOException {
        String input=directory.resolve("input.bin").toString();return metadata.raw==null?MintSession.open(input):metadata.raw.open(input);
    }
    private static void binding(Path directory,String sourceHash,String debugHash,byte[] debugBytes)throws Exception {
        String[] lines=Files.readString(directory.resolve("program.mint.debug"),StandardCharsets.US_ASCII).split("\n",-1);
        check(lines.length==5&&lines[0].equals("MINT_DEBUG 1")&&lines[1].equals(sourceHash)&&lines[2].equals(debugHash)&&lines[3].equals("0")&&lines[4].isEmpty(),"external debug sidecar retains exact verified source/content SHA-256 binding");
        check(Arrays.equals(Files.readAllBytes(directory.resolve("program.mint.debug."+debugHash+".bin")),debugBytes),"content-addressed private debug bytes preserved exactly");
    }
    private static void restored(ProjectArchive.Restored result,long entry,String comment,String format,String sourceHash,String debugHash,byte[] debugBytes)throws Exception {
        Path directory=result.binary.getParentFile().toPath();binding(directory,sourceHash,debugHash,debugBytes);
        try(MintSession session=open(directory,result.metadata)) {
            session.attachProject(directory.resolve("program.mint").toString());session.analyze();
            check(session.annotation(entry,"comment").equals(comment),"native restored Program retains private research comment");
            check(session.types().contains("MintNode")&&session.typesCHeader().contains("ArchivedNodeAlias"),"restored native baseline validates user alias depending on externally imported MintNode");
            check(session.debugInfo().contains(format),"restored native debug provenance remains "+format);
            check(functionNamed(session,"mint_debug_entry")==entry,"external function identity survives independent restore and native analysis");
        }
    }
    private static byte[] corruptedDebugEntry(byte[] archive)throws Exception {
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();boolean changed=false;
        try(ZipInputStream input=new ZipInputStream(new ByteArrayInputStream(archive));ZipOutputStream output=new ZipOutputStream(bytes)) {
            ZipEntry entry;while((entry=input.getNextEntry())!=null) {
                byte[] content=input.readAllBytes();if(entry.getName().equals("external-debug.bin")){check(content.length>0,"negative fixture has actual external debug content");content[0]^=1;changed=true;}
                // Recompute ZIP CRC normally so restore must reject its bound
                // SHA-256, not merely malformed compression/container bytes.
                output.putNextEntry(new ZipEntry(entry.getName()));output.write(content);output.closeEntry();input.closeEntry();
            }
        }
        check(changed,"negative archive alters only external-debug.bin");return bytes.toByteArray();
    }
    private static void workflow(Path temporary,Path binaryFixture,Path debugFixture,boolean pdb)throws Exception {
        String label=pdb?"pdb":"dwarf",format=pdb?"PDB7/CodeView":"DWARF";Path source=Files.createDirectory(temporary.resolve(label+"-source")),input=source.resolve("input.bin"),project=source.resolve("program.mint");
        byte[] original=Files.readAllBytes(binaryFixture),debugBytes=Files.readAllBytes(debugFixture);Files.copy(binaryFixture,input);String sourceHash=sha(original),debugHash=sha(debugBytes),comment=label+" external metadata — приватна примітка";long entry;
        try(MintSession session=MintSession.open(input.toString())) {
            session.attachProject(project.toString());session.analyze();session.importDebug(debugFixture.toString(),false);
            check(session.debugInfo().contains(format)&&session.types().contains("MintNode"),"actual "+format+" import enters native authoritative baseline");entry=functionNamed(session,"mint_debug_entry");
            session.defineType("ArchivedNodeAlias=MintNode");session.edit(entry,"comment",comment);
            check(session.typesCHeader().contains("ArchivedNodeAlias"),"user alias requires real externally imported struct layout");
            if(!pdb)check(session.sourceLocation(entry).contains("dwarf_fixture.c:"),"external DWARF source location reaches JNI before backup");
        }
        binding(source,sourceHash,debugHash,debugBytes);byte[] originalProgram=Files.readAllBytes(project),originalBinding=Files.readAllBytes(source.resolve("program.mint.debug"));
        ProjectArchive.Metadata metadata=new ProjectArchive.Metadata(label+" native archive",null,entry,entry,3);ByteArrayOutputStream output=new ByteArrayOutputStream();ProjectArchive.write(output,source.toFile(),metadata,new AtomicBoolean(false));byte[] archive=output.toByteArray();
        Set<String> entries=new HashSet<>();try(ZipInputStream zip=new ZipInputStream(new ByteArrayInputStream(archive))){ZipEntry entryFile;while((entryFile=zip.getNextEntry())!=null){entries.add(entryFile.getName());zip.closeEntry();}}
        check(entries.equals(new HashSet<>(Arrays.asList("manifest.mint","input.bin","program.mint","debug.metadata","external-debug.bin"))),"archive contains authoritative binary/Program/debug only, no cache or executable extension");
        Path projects=Files.createDirectory(temporary.resolve(label+"-restores"));AtomicInteger validations=new AtomicInteger();
        ProjectArchive.Validator validator=(directory,configuration)-> {
            validations.incrementAndGet();binding(directory.toPath(),sourceHash,debugHash,debugBytes);
            check(!Files.exists(directory.toPath().resolve("program.mint.analysis")),"native stage validation begins without derived analysis cache");
            try(MintSession session=open(directory.toPath(),configuration)) {
                // Restore must adopt the sidecar before authoritative aliases
                // are validated, but must not analyze/create a staging cache.
                session.attachProject(new java.io.File(directory,"program.mint").getAbsolutePath());
                check(session.types().contains("ArchivedNodeAlias")&&session.debugInfo().contains(format),"attach-only native validator restores baseline before dependent user type validation");
            }
            check(!Files.exists(directory.toPath().resolve("program.mint.analysis")),"attach-only validator does not publish a staging analysis cache");
        };
        ProjectArchive.Restored first=ProjectArchive.restore(new ByteArrayInputStream(archive),projects.toFile(),new AtomicBoolean(false),validator),second=ProjectArchive.restore(new ByteArrayInputStream(archive),projects.toFile(),new AtomicBoolean(false),validator);
        check(validations.get()==2&&!first.binary.getCanonicalPath().equals(second.binary.getCanonicalPath()),"repeated archive restores validate and publish independent native projects");
        check(first.metadata.name.equals(metadata.name)&&first.metadata.selected==entry&&first.metadata.listing==entry&&first.metadata.pane==3,"workspace name/navigation preserved by portable archive");
        restored(first,entry,comment,format,sourceHash,debugHash,debugBytes);restored(second,entry,comment,format,sourceHash,debugHash,debugBytes);
        Path firstDirectory=first.binary.getParentFile().toPath();try(MintSession edited=open(firstDirectory,first.metadata)){edited.attachProject(firstDirectory.resolve("program.mint").toString());edited.analyze();edited.edit(entry,"comment","independent first restore only");}
        restored(first,entry,"independent first restore only",format,sourceHash,debugHash,debugBytes);restored(second,entry,comment,format,sourceHash,debugHash,debugBytes);
        check(Arrays.equals(original,Files.readAllBytes(first.binary.toPath()))&&Arrays.equals(original,Files.readAllBytes(second.binary.toPath())),"independent restore edits never mutate either imported binary");
        Path rejected=Files.createDirectory(temporary.resolve(label+"-rejected"));int priorValidations=validations.get();boolean refused=false;
        try{ProjectArchive.restore(new ByteArrayInputStream(corruptedDebugEntry(archive)),rejected.toFile(),new AtomicBoolean(false),validator);}catch(IOException expected){refused=expected.getMessage().contains("checksum mismatch");}
        check(refused&&validations.get()==priorValidations,"corrupted external ZIP entry rejected by SHA-256 before native validation");try(Stream<Path> files=Files.list(rejected)){check(files.count()==0,"rejected corrupt archive publishes nothing and removes owned stage");}
        check(Arrays.equals(original,Files.readAllBytes(input))&&Arrays.equals(originalProgram,Files.readAllBytes(project))&&Arrays.equals(originalBinding,Files.readAllBytes(source.resolve("program.mint.debug"))),"backup/restore/conflicting edits preserve original private input/Program/debug binding");
        check(Arrays.equals(original,Files.readAllBytes(binaryFixture))&&Arrays.equals(debugBytes,Files.readAllBytes(debugFixture)),"source compiler fixtures remain unchanged");
    }
    // ---- recorded identity and the selected Mach-O slice -------------------

    private static byte[] thin(boolean arm) {
        // The same hand-built thin little-endian Mach-O64 the native loader suite
        // uses: one __TEXT/__LINKEDIT pair, a __text and __cstring section, the
        // entry in LC_MAIN at file offset 0x200 (VA base+0x200), two symbols and
        // one import. Nothing here is executable; the loader only parses bytes.
        final long base = 0x100000000L;
        byte[] bytes = new byte[0x600];
        put32(bytes, 0, 0xfeedfacf); put32(bytes, 4, arm ? 0x0100000c : 0x01000007); put32(bytes, 8, 3);
        put32(bytes, 12, 2); put32(bytes, 16, 6); put32(bytes, 20, 408); put32(bytes, 24, 0x200000);
        int at = 32;
        put32(bytes, at, 0x19); put32(bytes, at + 4, 232); ascii(bytes, at + 8, "__TEXT");
        put64(bytes, at + 24, base); put64(bytes, at + 32, 0x400); put64(bytes, at + 48, 0x400);
        put32(bytes, at + 56, 5); put32(bytes, at + 60, 5); put32(bytes, at + 64, 2);
        ascii(bytes, at + 72, "__text"); ascii(bytes, at + 88, "__TEXT");
        put64(bytes, at + 104, base + 0x200); put64(bytes, at + 112, 0x80); put32(bytes, at + 120, 0x200);
        put32(bytes, at + 136, 0x80000400);
        ascii(bytes, at + 152, "__cstring"); ascii(bytes, at + 168, "__TEXT");
        put64(bytes, at + 184, base + 0x280); put64(bytes, at + 192, 0x40); put32(bytes, at + 200, 0x280);
        put32(bytes, at + 216, 2);
        at += 232;
        put32(bytes, at, 0x19); put32(bytes, at + 4, 72); ascii(bytes, at + 8, "__LINKEDIT");
        put64(bytes, at + 24, base + 0x1000); put64(bytes, at + 32, 0x200); put64(bytes, at + 40, 0x400);
        put64(bytes, at + 48, 0x200); put32(bytes, at + 56, 1); put32(bytes, at + 60, 1);
        at += 72;
        put32(bytes, at, 0x80000028); put32(bytes, at + 4, 24); put64(bytes, at + 8, 0x200);
        at += 24;
        put32(bytes, at, 2); put32(bytes, at + 4, 24); put32(bytes, at + 8, 0x400); put32(bytes, at + 12, 2);
        put32(bytes, at + 16, 0x420); put32(bytes, at + 20, 0x20);
        at += 24;
        put32(bytes, at, 0x26); put32(bytes, at + 4, 16); put32(bytes, at + 8, 0x450); put32(bytes, at + 12, 4);
        at += 16;
        put32(bytes, at, 0xc); put32(bytes, at + 4, 40); put32(bytes, at + 8, 24);
        ascii(bytes, at + 24, "libc.dylib");
        if (!arm) bytes[0x200] = (byte) 0xc3;
        else { put32(bytes, 0x200, 0xd28000e0); put32(bytes, 0x204, 0xd65f03c0); }
        ascii(bytes, 0x280, "hello native world");
        put32(bytes, 0x400, 1); bytes[0x404] = 0xf; bytes[0x405] = 1;
        put64(bytes, 0x408, base + 0x200); put32(bytes, 0x410, 8); bytes[0x414] = 1;
        ascii(bytes, 0x421, "_entry"); ascii(bytes, 0x428, "_puts");
        bytes[0x450] = (byte) 0x80; bytes[0x451] = 4; bytes[0x452] = 0x20;
        return bytes;
    }
    /** A universal container. The slice table starts at offset 8 and each entry
     * is the 20-byte narrow kind; slices follow at 0x1000, 0x2000, … with their
     * real sizes, so the loader's extent, overlap and power-of-two alignment
     * checks are all satisfied by construction. */
    private static byte[] container(byte[]... slices) {
        final long header = 8 + 20L * slices.length;
        long total = 0x1000L * slices.length + slices[slices.length - 1].length;
        byte[] bytes = new byte[(int) total];
        put32(bytes, 0, 0xcafebabe); put32(bytes, 4, slices.length);
        for (int i = 0; i < slices.length; i++) {
            final boolean arm = slices[i][4] == (byte) 0x0c;
            put32(bytes, 8 + i * 20, arm ? 0x0100000c : 0x01000007);
            put32(bytes, 12 + i * 20, 0); put32(bytes, 16 + i * 20, 0x1000 * (i + 1));
            put32(bytes, 20 + i * 20, slices[i].length); put32(bytes, 24 + i * 20, 12);
            System.arraycopy(slices[i], 0, bytes, 0x1000 * (i + 1), slices[i].length);
        }
        check(header <= 0x1000, "slice table fits before the first slice");
        return bytes;
    }
    private static void put32(byte[] bytes, int at, long value) {
        bytes[at] = (byte) value; bytes[at + 1] = (byte) (value >>> 8);
        bytes[at + 2] = (byte) (value >>> 16); bytes[at + 3] = (byte) (value >>> 24);
    }
    private static void put64(byte[] bytes, int at, long value) { put32(bytes, at, value); put32(bytes, at + 4, value >>> 32); }
    private static void ascii(byte[] bytes, int at, String text) {
        byte[] raw = text.getBytes(StandardCharsets.US_ASCII); System.arraycopy(raw, 0, bytes, at, raw.length);
    }

    /** Rewrite one manifest field and rebuild the container with a correct entry
     * CRC. The manifest is deflated inside the archive, so a byte splice does not
     * work; every other entry is copied verbatim. */
    private static byte[] rewrite(byte[] archive, String from, String to) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipInputStream input = new ZipInputStream(new ByteArrayInputStream(archive));
             ZipOutputStream output = new ZipOutputStream(out)) {
            ZipEntry entry;
            while ((entry = input.getNextEntry()) != null) {
                byte[] content = input.readAllBytes();
                if (entry.getName().equals("manifest.mint")) {
                    String text = new String(content, StandardCharsets.UTF_8);
                    check(text.contains(from), "manifest carries " + from.trim());
                    content = text.replace(from, to).getBytes(StandardCharsets.UTF_8);
                }
                output.putNextEntry(new ZipEntry(entry.getName()));
                output.write(content); output.closeEntry(); input.closeEntry();
            }
        }
        return out.toByteArray();
    }

    private static byte[] archiveOf(Path directory, ProjectArchive.Metadata metadata) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        ProjectArchive.write(output, directory.toFile(), metadata, new AtomicBoolean(false));
        return output.toByteArray();
    }
    private static int refused(byte[] archive, Path storage, ProjectArchive.Validator validator, String expected) throws Exception {
        try {
            ProjectArchive.restore(new ByteArrayInputStream(archive), storage.toFile(), new AtomicBoolean(false), validator);
            throw new AssertionError("archive accepted: " + expected);
        } catch (IOException failure) {
            check(failure.getMessage().contains(expected), "rejected with '" + expected + "': " + failure.getMessage());
        }
        try (Stream<Path> files = Files.list(storage)) { check(files.count() == 0, "refusal publishes nothing in " + storage.getFileName()); }
        return 1;
    }

    /** Import must not adopt a Program that describes a different binary, and the
     * archive's slice field must be the slice the Program was recorded against:
     * the loader must never fall back to whichever slice it can parse. */
    private static void containment(Path temporary, Path binaryFixture) throws Exception {
        byte[] original = Files.readAllBytes(binaryFixture);

        Path recorded = Files.createDirectory(temporary.resolve("identity-recorded"));
        Files.copy(binaryFixture, recorded.resolve("input.bin"));
        long entry;
        try (MintSession session = MintSession.open(recorded.resolve("input.bin").toString())) {
            session.attachProject(recorded.resolve("program.mint").toString()); session.analyze();
            entry = functionNamed(session, "mint_debug_entry");
            session.edit(entry, "comment", "recorded identity");
        }
        Path restores = Files.createDirectory(temporary.resolve("identity-restores"));
        AtomicReference<String> arch = new AtomicReference<>("-");
        ProjectArchive.Validator validator = (directory, configuration) -> {
            try (MintSession session = open(directory.toPath(), configuration)) {
                arch.set(session.imageSummary().lines().filter(l -> l.startsWith("arch=")).findFirst().orElse("-"));
                session.attachProject(new java.io.File(directory, "program.mint").getAbsolutePath());
            }
        };
        // Positive: the pair as recorded.
        byte[] matched = archiveOf(recorded, new ProjectArchive.Metadata("identity", null, entry, entry, 0));
        ProjectArchive.Restored accepted = ProjectArchive.restore(
                new ByteArrayInputStream(matched), restores.toFile(), new AtomicBoolean(false), validator);
        check(arch.get().equals("arch=arm64") || arch.get().equals("arch=x86-64"),
                "validator parsed a native slice: " + arch.get());
        check(accepted.binary.isFile() && new String(Files.readAllBytes(
                accepted.binary.toPath().getParent().resolve("program.mint")), StandardCharsets.UTF_8)
                .contains("recorded identity"), "matching binary/Program pair publishes with its edit");

        // Negative: one byte of the binary changed, the manifest re-hashed, so
        // only the recorded source identity can object. A different project
        // directory with the old Program is the same case.
        Path foreign = Files.createDirectory(temporary.resolve("identity-foreign"));
        byte[] flipped = original.clone(); flipped[flipped.length - 1] ^= 0x5a;
        Files.write(foreign.resolve("input.bin"), flipped);
        Files.copy(recorded.resolve("program.mint"), foreign.resolve("program.mint"));
        byte[] mixed = archiveOf(foreign, new ProjectArchive.Metadata("identity", null, entry, entry, 0));
        Path mixedStorage = Files.createDirectory(temporary.resolve("identity-mixed"));
        refused(mixed, mixedStorage, validator, "different binary or raw configuration");

        // ---- selected slice ----
        byte[] thinArm = thin(true), thinX86 = thin(false), both = container(thinX86, thinArm);
        Path slice = Files.createDirectory(temporary.resolve("slice"));
        Path input = slice.resolve("input.bin"); Files.write(input, both);
        Path program = slice.resolve("program.mint");
        // The thin image carries its entry in LC_MAIN at file offset 0x200, which
        // the loader maps at base+0x200; the arm slice is the numeric-2 slice.
        final long armEntry = 0x100000200L;
        try (MintSession session = MintSession.openMachO(input.toString(), "aarch64")) {
            session.attachProject(program.toString()); session.analyze();
            check(session.imageSummary().contains("arch=arm64"), "fixture arm slice really loaded before the edit");
            session.edit(armEntry, "comment", "recorded second slice");
        }
        byte[] sliced = archiveOf(slice, new ProjectArchive.Metadata(
                "slice", RawImportConfig.machOSlice("aarch64"), armEntry, armEntry, 1));
        Path sliceStorage = Files.createDirectory(temporary.resolve("slice-restores"));
        arch.set("-");
        ProjectArchive.Restored selected = ProjectArchive.restore(
                new ByteArrayInputStream(sliced), sliceStorage.toFile(), new AtomicBoolean(false), validator);
        check("arch=arm64".equals(arch.get()), "the recorded slice is the one that runs, not the first: " + arch.get());
        check(selected.metadata.raw != null && selected.metadata.raw.machOSlice &&
                "aarch64".equals(selected.metadata.raw.decoderId()), "the restored archive keeps its explicit slice");

        // The archive's slice field says x86-64 while the Program was recorded on
        // the second slice: the other slice parses perfectly well, so only the
        // identity can refuse it.
        byte[] otherSlice = rewrite(sliced, "\nraw=macho:aarch64\n", "\nraw=macho:x86-64\n");
        check(!Arrays.equals(sliced, otherSlice), "manifest slice field really changed");
        Path otherStorage = Files.createDirectory(temporary.resolve("slice-other"));
        arch.set("-");
        refused(otherSlice, otherStorage, validator, "different binary or raw configuration");
        check("arch=x86-64".equals(arch.get()), "the refused archive did parse the other slice: " + arch.get());

        // A container that does not carry the selected slice at all: open must
        // fail rather than analyse the arm slice under an x86-64 label.
        Path single = Files.createDirectory(temporary.resolve("slice-single"));
        Files.write(single.resolve("input.bin"), container(thinArm));
        Files.copy(program, single.resolve("program.mint"));
        byte[] absent = archiveOf(single, new ProjectArchive.Metadata(
                "one slice", RawImportConfig.machOSlice("x86-64"), armEntry, armEntry, 1));
        Path absentStorage = Files.createDirectory(temporary.resolve("slice-absent"));
        arch.set("-");
        refused(absent, absentStorage, validator, "no requested/supported little-endian native slice");
        check("-".equals(arch.get()), "no slice was opened for the absent selection, saw " + arch.get());

        check(Arrays.equals(original, Files.readAllBytes(binaryFixture)), "the compiler fixture stayed unchanged");
    }

    public static void main(String[] args)throws Exception {
        if(args.length!=4)throw new IllegalArgumentException("usage: ArchiveJniProbe stripped.so external.debug windows-types.exe windows-types.pdb");
        System.out.println("archive JNI engine: "+NativeCore.engineInfo());Path temporary=Files.createTempDirectory("mint-archive-jni-");
        try{workflow(temporary,Path.of(args[0]),Path.of(args[1]),false);workflow(temporary,Path.of(args[2]),Path.of(args[3]),true);containment(temporary,Path.of(args[0]));}
        finally{try(Stream<Path> files=Files.walk(temporary)){for(Path owned:(Iterable<Path>)files.sorted(Comparator.reverseOrder())::iterator)Files.deleteIfExists(owned);}}
        System.out.println("archive JNI contracts: "+checks+" checks passed");
    }
}
