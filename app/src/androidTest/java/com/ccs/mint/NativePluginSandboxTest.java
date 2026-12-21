package com.ccs.mint;

import android.content.Context;
import android.content.pm.ServiceInfo;
import android.content.ComponentName;
import android.os.Build;
import android.os.Process;
import android.os.SystemClock;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import com.ccs.mint.plugin.SandboxPluginClient;
import com.ccs.mint.plugin.SandboxPluginService;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import static org.junit.Assert.*;

/**
 * Device half of the isolated worker contract: a real isolated UID/PID, real descriptor handles,
 * real process death and a real deadline. The client-side state machine is
 * {@code SandboxCallTest} on the JVM; this suite proves the Android plumbing that a JVM stub cannot.
 *
 * <p>Every case also proves the call stays repeatable: after a cancel, a crash or a deadline the
 * next call has to reach a fresh worker instead of reporting a silent success on a dead one.
 */
@RunWith(AndroidJUnit4.class)
public class NativePluginSandboxTest {
    private final Context context=InstrumentationRegistry.getInstrumentation().getTargetContext();
    private File copy(InputStream input,String suffix)throws Exception {
        File file=File.createTempFile("sandbox-test-",suffix,context.getCodeCacheDir());
        try(InputStream source=input;FileOutputStream output=new FileOutputStream(file)) {
            assertTrue(file.setReadOnly());byte[] bytes=new byte[65536];int n;long count=0;
            while((n=source.read(bytes))!=-1){count+=n;assertTrue(count<=16*1024*1024);output.write(bytes,0,n);}output.getFD().sync();
        }
        return file;
    }
    private File plugin()throws Exception {
        try(ZipFile apk=new ZipFile(context.getApplicationInfo().sourceDir)) {
            for(String abi:Build.SUPPORTED_ABIS){ZipEntry entry=apk.getEntry("lib/"+abi+"/libmint_sandbox_probe.so");if(entry!=null)return copy(apk.getInputStream(entry),".so");}
        }
        Assume.assumeTrue("Build with -PmintSandboxTestPlugin=true",false);return null;
    }
    /** Local port the probe tries to reach; a denied network name is what a sandboxed worker reports. */
    private int localPort()throws Exception {try(ServerSocket socket=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){return socket.getLocalPort();}}
    private static final class Result {boolean success;String output;int uid,pid;}

    /** One live call plus its files, so a test can cancel it or watch the worker while it runs. */
    private final class Run {
        final Result result=new Result();final CountDownLatch done=new CountDownLatch(1);
        final AtomicReference<SandboxPluginClient> worker=new AtomicReference<>();File binary,plugin;int calls;
        Run begin(String command,String arguments,long timeout)throws Exception {
            Assume.assumeTrue(Build.VERSION.SDK_INT>=29);
            binary=copy(context.getAssets().open("libmintdemo.so"),".bin");plugin=plugin();
            InstrumentationRegistry.getInstrumentation().runOnMainSync(()->{
                SandboxPluginClient client=new SandboxPluginClient(context,binary,plugin,"sandbox_probe/"+command,arguments,"",0,0,false,timeout,
                        (success,output,uid,pid)->{++calls;result.success=success;result.output=output;result.uid=uid;result.pid=pid;done.countDown();});
                worker.set(client);client.start();
            });
            return this;
        }
        Result await(long ms)throws Exception {assertTrue("worker deadline",done.await(ms,TimeUnit.MILLISECONDS));return result;}
        int waitForWorker()throws Exception {
            assertTrue("worker reported its identity",waitFor(()->worker.get()!=null && worker.get().workerPid()>0,20000));
            return worker.get().workerPid();
        }
        void cancel() {InstrumentationRegistry.getInstrumentation().runOnMainSync(()->{if(worker.get()!=null)worker.get().close();});}
        void finish() {cancel();binary.delete();plugin.delete();}
    }
    private static boolean waitFor(BooleanSupplier condition,long ms)throws Exception {
        for(long until=SystemClock.elapsedRealtime()+ms;SystemClock.elapsedRealtime()<until;Thread.sleep(25))if(condition.getAsBoolean())return true;
        return condition.getAsBoolean();
    }
    /** The worker process has to be gone, not merely unused: its PID disappears from /proc. */
    private static boolean workerStopped(int pid,long ms)throws Exception {return waitFor(()->!new File("/proc/"+pid).exists(),ms);}

    private Result run(String command,String arguments,long timeout)throws Exception {
        Run run=new Run().begin(command,arguments,timeout);
        try {return run.await(timeout+15000);} finally {run.finish();}
    }
    /** A worker that answers, for continuity after a cancel or a crash. */
    private Result probe() throws Exception {return run("probe",context.getFilesDir().getAbsolutePath()+"\n"+localPort(),60000);}

    @Test public void manifestRequiresNonExportedIsolatedService()throws Exception {
        ServiceInfo service=context.getPackageManager().getServiceInfo(new ComponentName(context,SandboxPluginService.class),0);
        assertFalse(service.exported);assertTrue((service.flags&ServiceInfo.FLAG_ISOLATED_PROCESS)!=0);
    }
    @Test public void nativeCodeCannotReadPrivateFilesConnectOrEditHostProgram()throws Exception {
        File secret=File.createTempFile("parent-private-",".txt",context.getFilesDir());
        try(FileOutputStream output=new FileOutputStream(secret);ServerSocket listener=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))) {
            output.write("parent-only".getBytes(java.nio.charset.StandardCharsets.UTF_8));output.getFD().sync();
            Result result=run("probe",secret.getAbsolutePath()+"\n"+listener.getLocalPort(),60000);
            assertTrue(result.output,result.success);assertNotEquals(Process.myUid(),result.uid);assertNotEquals(Process.myPid(),result.pid);
            assertTrue(result.output,result.output.contains("private=denied"));assertTrue(result.output,result.output.contains("network=denied"));
            assertTrue(result.output,result.output.contains("allow_edits=0"));
        } finally {secret.delete();}
    }
    @Test public void hostApiRejectsProgramEdits()throws Exception {
        Result result=run("edit","",60000);assertFalse(result.output,result.success);
        assertTrue(result.output,result.output.contains("plugin invocation is read-only"));
        assertTrue(result.output,result.pid>0);assertNotEquals(Process.myPid(),result.pid);
    }
    @Test public void nativeCrashIsContainedAndTheNextCallGetsAFreshWorker()throws Exception {
        Result result=run("crash","",60000);assertFalse(result.output,result.success);
        assertTrue(result.output,result.pid>0);assertNotEquals(Process.myPid(),result.pid);
        assertTrue(result.output,result.output.contains("crashed") || result.output.contains("binding died"));
        // Death is a reported failure, and the next call must not reuse the dead worker either.
        Result next=probe();
        assertTrue(next.output,next.success);assertNotEquals(result.pid,next.pid);
        assertNotEquals(Process.myUid(),next.uid);
    }
    @Test public void cancellationEndsTheWaitStopsTheWorkerAndTheNextCallIsClean()throws Exception {
        Run first=new Run().begin("hang","",60000);
        int pid;
        try {
            pid=first.waitForWorker();
            assertNotEquals(Process.myPid(),pid);
            first.cancel();
            Result cancelled=first.await(5000);
            assertFalse("a cancelled call is not a success",cancelled.success);
            assertTrue(cancelled.output,cancelled.output.contains("cancelled"));
            assertFalse("cancellation is not the deadline: "+cancelled.output,cancelled.output.contains("timed out"));
            assertEquals("one reason per call",1,first.calls);
            assertTrue("the worker has to stop working",workerStopped(pid,5000));
        } finally {first.finish();}
        Result next=probe();
        assertTrue(next.output,next.success);assertTrue(next.pid>0);assertNotEquals(pid,next.pid);
    }
    @Test public void theDeadlineBoundsTheWaitAndLeavesNoWorkerBehind()throws Exception {
        long started=SystemClock.elapsedRealtime();
        Run run=new Run().begin("hang","",3000);
        int pid;
        try {
            pid=run.waitForWorker();
            Result result=run.await(3000+15000);
            long elapsed=SystemClock.elapsedRealtime()-started;
            assertFalse(result.output,result.success);
            assertTrue(result.output,result.output.contains("timed out"));
            assertTrue("the wait is bounded, not open-ended: "+elapsed+" ms",elapsed<3000+5000);
            assertEquals("one reason per call",1,run.calls);
            assertTrue("a deadline is reported as a dead worker, not measured",workerStopped(pid,5000));
        } finally {run.finish();}
        assertTrue("the deadline is a wait bound, so the next call works normally",probe().success);
    }
}
