import com.ccs.mint.core.MintSession;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.CancellationException;

/** UX-06. Stop wins immediately after the UI pins the ready handle for a manual refresh. */
public final class ReanalysisProbe {
    private static void require(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("mint-refresh-");
        Path image = root.resolve("sample.bin"), project = root.resolve("sample.mint");
        try {
            Files.write(image, ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                    .putInt(0xd28000e0).putInt(0xd65f03c0).array());
            try (MintSession session = MintSession.openRaw(image.toString(), "aarch64", 0x1000, 0x1000)) {
                session.attachProject(project.toString());
                session.analyze();
                session.edit(0x1000, "comment", "keep");
                byte[] saved = Files.readAllBytes(project);
                String before = session.decompiledC(0x1000);
                session.cancelAnalysis();
                try {
                    session.reanalyze();
                    throw new AssertionError("manual reanalysis ignored Stop");
                } catch (CancellationException expected) {
                    require(expected.getMessage().contains("cancelled"), "cancellation reason lost across JNI");
                } finally {
                    session.finishEditCancellation();
                }
                require(session.analysisPhase() == MintSession.AnalysisPhase.READY && session.progress() == 100,
                        "previous revision is unavailable");
                require(!before.isEmpty() && before.equals(session.decompiledC(0x1000)), "previous analysis lost");
                session.reanalyze();
                require(before.equals(session.decompiledC(0x1000)) && session.undoDepth() == 1 &&
                        "keep".equals(session.annotation(0x1000, "comment")) &&
                        Arrays.equals(saved, Files.readAllBytes(project)), "retry changed the workspace");
                session.undoEdit(false);
                require(session.annotation(0x1000, "comment").isEmpty(), "undo after retry failed");
            }
            System.out.println("JNI cancellation, ready workspace, retry and undo passed");
        } finally {
            try (var entries = Files.list(root)) {
                for (Path path : entries.toList()) Files.delete(path);
            }
            Files.delete(root);
        }
    }
}
