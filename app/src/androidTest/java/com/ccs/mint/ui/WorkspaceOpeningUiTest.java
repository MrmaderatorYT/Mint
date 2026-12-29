package com.ccs.mint.ui;

import android.app.Instrumentation;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.content.pm.ActivityInfo;
import android.content.res.Configuration;
import android.view.View;
import android.widget.TextView;

import androidx.lifecycle.Lifecycle;
import androidx.lifecycle.ViewModelProvider;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;
import com.google.android.material.tabs.TabLayout;

import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;
import java.util.stream.Stream;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.isNotChecked;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public final class WorkspaceOpeningUiTest {
    @Rule public final LookRule look = new LookRule(WorkspaceLook.TABS);
    @Rule public final ProjectFolderRule folder = new ProjectFolderRule();

    @Test public void stopAfterEditCommitDoesNotCancelNextEdit() throws Exception {
        try (Fixture fixture = new Fixture();
             var scenario = ActivityScenario.launch(WorkspaceActivity.class)) {
            scenario.onActivity(activity -> fixture.open(activity, fixture.original));
            awaitPseudoC(scenario, fixture);
            var original = fixture.model.session();
            var committed = new CountDownLatch(1);
            var finish = new CountDownLatch(1);
            var edit = fixture.model.worker().submit(() -> fixture.model.runStructuralEdit(original, () -> {
                original.edit(0x1000, "comment", "committed");
                committed.countDown();
                try {
                    assertTrue(finish.await(15, TimeUnit.SECONDS));
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(ex);
                }
            }));
            try {
                assertTrue(committed.await(10, TimeUnit.SECONDS));
                awaitView(scenario, activity -> activity.findViewById(R.id.cancel_analysis).isShown());
                scenario.onActivity(activity -> assertTrue(activity.findViewById(R.id.cancel_analysis).performClick()));
            } finally {
                finish.countDown();
            }
            edit.get(10, TimeUnit.SECONDS);
            fixture.model.worker().submit(() -> {
                assertEquals("committed", original.annotation(0x1000, "comment"));
                fixture.model.runStructuralEdit(original, () -> original.edit(0x1000, "comment", "next"));
                assertEquals("next", original.annotation(0x1000, "comment"));
                original.undoEdit(false);
                assertEquals("committed", original.annotation(0x1000, "comment"));
            }).get(10, TimeUnit.SECONDS);
        }
    }

    @Test public void theToolsOfferThePageForSupport() throws Exception {
        var instrumentation = InstrumentationRegistry.getInstrumentation();
        var browser = new SupportLinkDeviceTest.Browser();
        instrumentation.addMonitor(browser);
        try (Fixture fixture = new Fixture();
             var scenario = ActivityScenario.launch(WorkspaceActivity.class)) {
            scenario.onActivity(activity -> fixture.open(activity, fixture.original));
            awaitPseudoC(scenario, fixture);
            scenario.onActivity(activity -> assertTrue(activity.findViewById(R.id.project_actions).performClick()));
            onView(withText(R.string.support_mint)).perform(androidx.test.espresso.action.ViewActions.scrollTo(), click());
            browser.check();
        } finally {
            instrumentation.removeMonitor(browser);
        }
    }

    @Test public void criticalMemoryDropsOnlyTheReplacementAndPreservesUndo() throws Exception {
        try (Fixture fixture = new Fixture();
             var scenario = ActivityScenario.launch(WorkspaceActivity.class)) {
            scenario.onActivity(activity -> fixture.open(activity, fixture.original));
            awaitPseudoC(scenario, fixture);
            var original = fixture.model.session();
            String body = fixture.model.worker().submit(() -> {
                original.edit(0x1000, "comment", "retain on trim");
                original.functionIr(0x1000);
                original.cfg(0x1000);
                return original.decompiledC(0x1000);
            }).get(10, TimeUnit.SECONDS);
            try {
                scenario.onActivity(activity -> fixture.open(activity, fixture.blocked));
                fixture.awaitVisiblePhase(scenario);
                scenario.onActivity(activity -> {
                    activity.onTrimMemory(android.content.ComponentCallbacks2.TRIM_MEMORY_RUNNING_CRITICAL);
                    assertEquals(WorkspaceViewModel.Phase.FAILED, fixture.model.state().getValue().phase);
                });
            } finally {
                fixture.release.countDown();
            }
            fixture.model.worker().submit(() -> {
                assertSame(original, fixture.model.session());
                assertEquals(body, original.decompiledC(0x1000));
                assertEquals("retain on trim", original.annotation(0x1000, "comment"));
                original.undoEdit(false);
                assertEquals("", original.annotation(0x1000, "comment"));
                original.undoEdit(true);
                assertEquals("retain on trim", original.annotation(0x1000, "comment"));
            }).get(15, TimeUnit.SECONDS);
            scenario.onActivity(activity -> assertSame(original, fixture.model.session()));
        }
    }

    @Test public void cancellingSearchKeepsSelectionAndOnlyTheRetryCanNavigate() throws Exception {
        try (Fixture fixture = new Fixture();
             var scenario = ActivityScenario.launch(WorkspaceActivity.class)) {
            scenario.onActivity(activity -> fixture.open(activity, fixture.original));
            awaitPseudoC(scenario, fixture);
            var original = new AtomicReference<String>();
            var releaseSearch = new CountDownLatch(1);
            var previous = fixture.model.worker().submit(() -> {
                assertTrue(releaseSearch.await(15, TimeUnit.SECONDS));
                return null;
            });
            try {
                scenario.onActivity(activity -> {
                    original.set(activity.<TextView>findViewById(R.id.text).getText().toString());
                    activity.search("bytes: e0 00 80 d2");
                    assertTrue(activity.findViewById(R.id.cancel_analysis).isShown());
                    assertTrue(activity.findViewById(R.id.cancel_analysis).performClick());
                });
            } finally {
                releaseSearch.countDown();
            }
            previous.get(15, TimeUnit.SECONDS);
            awaitView(scenario, activity -> !activity.findViewById(R.id.cancel_analysis).isShown());
            scenario.onActivity(activity -> {
                assertOriginalPseudoC(activity, original.get());
                activity.search("0x1004");
            });
            awaitView(scenario, activity -> !activity.findViewById(R.id.cancel_analysis).isShown());
            onView(withText(org.hamcrest.Matchers.startsWith("0x1004  address"))).inRoot(isDialog()).perform(click());
            awaitView(scenario, activity -> activity.<TabLayout>findViewById(R.id.nav).getSelectedTabPosition() == Pane.DISASM);
            scenario.onActivity(activity -> assertEquals(0x1004, fixture.model.navigationHistory().current()));
        }
    }

    @Test public void luaEditsRequireOptInAndStopCancelsTheQueuedRun() throws Exception {
        try (Fixture fixture = new Fixture();
             var scenario = ActivityScenario.launch(WorkspaceActivity.class)) {
            scenario.onActivity(activity -> fixture.open(activity, fixture.original));
            awaitPseudoC(scenario, fixture);
            String cancelledNativeRun = fixture.model.worker().submit(() -> fixture.model.session().runScript(
                    "mint.edit('0x1000','comment','JNI cancellation missed')", true, new AtomicBoolean(true)))
                    .get(10, TimeUnit.SECONDS);
            assertTrue(cancelledNativeRun, cancelledNativeRun.contains("script cancelled"));
            assertEquals("", scriptComment(fixture));
            String edit = "mint.edit('0x1000','comment','Lua opt-in')";
            scenario.onActivity(activity -> activity.promptScript(edit));
            onView(withText(R.string.advanced_script_allow_edits)).inRoot(isDialog()).check(matches(isNotChecked()));
            onView(withText(R.string.advanced_run)).inRoot(isDialog()).perform(click());
            assertEquals("", scriptComment(fixture));
            onView(withText(R.string.ws_close)).inRoot(isDialog()).perform(click());

            scenario.onActivity(activity -> activity.promptScript(edit));
            onView(withText(R.string.advanced_script_allow_edits)).inRoot(isDialog()).perform(click());
            onView(withText(R.string.advanced_run)).inRoot(isDialog()).perform(click());
            assertEquals("Lua opt-in", scriptComment(fixture));
            onView(withText(R.string.ws_close)).inRoot(isDialog()).perform(click());

            var releaseScript = new CountDownLatch(1);
            var precedingWork = fixture.model.worker().submit(() -> {
                assertTrue(releaseScript.await(45, TimeUnit.SECONDS));
                return null;
            });
            try {
                scenario.onActivity(activity -> activity.promptScript(
                        "mint.edit('0x1000','comment','Cancelled edit')"));
                onView(withText(R.string.advanced_script_allow_edits)).inRoot(isDialog()).perform(click());
                onView(withText(R.string.advanced_run)).inRoot(isDialog()).perform(click());
                scenario.onActivity(activity -> {
                    View stop = activity.findViewById(R.id.cancel_analysis);
                    assertTrue(stop.isShown());
                    assertTrue(stop.isEnabled());
                    assertTrue(stop.performClick());
                    assertFalse("Stop did not acknowledge the Lua cancellation", stop.isEnabled());
                });
            } finally {
                releaseScript.countDown();
            }
            precedingWork.get(5, TimeUnit.SECONDS);
            assertEquals("Lua opt-in", scriptComment(fixture));
            onView(withText(R.string.advanced_script_cancelled)).inRoot(isDialog()).check(matches(isDisplayed()));
        }
    }

    private static String scriptComment(Fixture fixture) throws Exception {
        String comment = fixture.model.worker().submit(() -> fixture.model.session()
                .annotation(0x1000, "comment")).get(5, TimeUnit.SECONDS);
        InstrumentationRegistry.getInstrumentation().waitForIdleSync();
        return comment;
    }

    @Test public void confirmedEditAndNavigationSurviveBackgroundRotationAndRecreation() throws Exception {
        String comment = "Confirmed before recreation";
        try (Fixture fixture = new Fixture();
             var scenario = ActivityScenario.launch(WorkspaceActivity.class)) {
            scenario.onActivity(activity -> fixture.open(activity, fixture.original));
            awaitPseudoC(scenario, fixture);
            fixture.model.worker().submit(() -> {
                fixture.model.session().edit(0x1000, "comment", comment);
                return null;
            }).get(5, TimeUnit.SECONDS);
            byte[] committed = Files.readAllBytes(fixture.root.resolve("projects")
                    .resolve(fixture.original).resolve("program.mint"));
            scenario.onActivity(activity -> activity.<TabLayout>findViewById(R.id.nav).getTabAt(Pane.C).select());
            awaitView(scenario, activity -> activity.<TextView>findViewById(R.id.text).getText().toString().contains(comment));
            var before = new AtomicReference<String>();
            scenario.onActivity(activity ->
                    before.set(activity.<TextView>findViewById(R.id.text).getText().toString()));

            scenario.moveToState(Lifecycle.State.CREATED);
            scenario.moveToState(Lifecycle.State.RESUMED);
            awaitView(scenario, activity -> before.get().contentEquals(
                    activity.<TextView>findViewById(R.id.text).getText()));

            var rotated = new AtomicBoolean();
            scenario.onActivity(activity -> {
                boolean portrait = activity.getResources().getConfiguration().orientation
                        == Configuration.ORIENTATION_PORTRAIT;
                rotated.set(portrait);
                activity.setRequestedOrientation(portrait ? ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE
                        : ActivityInfo.SCREEN_ORIENTATION_PORTRAIT);
            });
            var rotationStatus = new AtomicReference<String>();
            awaitView(scenario, activity -> {
                int orientation = activity.getResources().getConfiguration().orientation;
                int expected = rotated.get() ? Configuration.ORIENTATION_LANDSCAPE
                        : Configuration.ORIENTATION_PORTRAIT;
                boolean samePseudoC = before.get().contentEquals(activity.<TextView>findViewById(R.id.text).getText());
                rotationStatus.set("orientation=" + orientation + ", expected=" + expected + ", samePseudoC=" + samePseudoC);
                return orientation == expected && samePseudoC;
            }, 15, rotationStatus);
            scenario.recreate();
            awaitView(scenario, activity -> before.get().contentEquals(
                    activity.<TextView>findViewById(R.id.text).getText()));
            scenario.onActivity(activity -> {
                assertOriginalPseudoC(activity, before.get());
                assertSame(fixture.model, new ViewModelProvider(activity).get(WorkspaceViewModel.class));
                assertEquals(fixture.original, fixture.model.openedProjectId());
                assertEquals(0x1000L, fixture.model.selectedAddress());
            });
            assertEquals(comment, fixture.model.worker().submit(() ->
                    fixture.model.session().annotation(0x1000, "comment")).get(5, TimeUnit.SECONDS));
            assertArrayEquals(committed, Files.readAllBytes(fixture.root.resolve("projects")
                    .resolve(fixture.original).resolve("program.mint")));
        }
    }

    @Test public void stopKeepsThePreviouslyRenderedPseudoCAndSelectedPane() throws Exception {
        try (Fixture fixture = new Fixture();
             var scenario = ActivityScenario.launch(WorkspaceActivity.class)) {
            try {
                scenario.onActivity(activity -> fixture.open(activity, fixture.original));
                awaitView(scenario, activity -> activity.findViewById(R.id.content).isShown()
                        && activity.<TextView>findViewById(R.id.text).getText().length() > 0);
                var before = new AtomicReference<String>();
                scenario.onActivity(activity -> {
                    before.set(activity.<TextView>findViewById(R.id.text).getText().toString());
                    fixture.open(activity, fixture.blocked);
                });

                fixture.awaitVisiblePhase(scenario);
                scenario.onActivity(activity -> {
                    assertOriginalPseudoC(activity, before.get());
                    assertTrue(activity.findViewById(R.id.cancel_analysis).performClick());
                    assertFalse(activity.findViewById(R.id.opening_status).isShown());
                    assertOriginalPseudoC(activity, before.get());
                    assertEquals(fixture.original, fixture.model.openedProjectId());
                    assertEquals(0x1000, fixture.model.selectedAddress());
                });
                fixture.release.countDown();
                fixture.model.worker().submit(() -> {}).get(5, TimeUnit.SECONDS);
                scenario.onActivity(activity -> assertOriginalPseudoC(activity, before.get()));
            } finally {
                fixture.release.countDown();
            }
        }
    }

    @Test public void stopOnFirstOpenReturnsToWelcome() throws Exception {
        Instrumentation instrumentation = InstrumentationRegistry.getInstrumentation();
        try (Fixture fixture = new Fixture();
             var scenario = ActivityScenario.launch(WorkspaceActivity.class)) {
            Instrumentation.ActivityMonitor welcome = null;
            try {
                scenario.onActivity(activity -> fixture.open(activity, fixture.blocked));
                fixture.awaitVisiblePhase(scenario);
                // Only the call of the start window: it is about the projects of the user, and no test may touch them.
                welcome = instrumentation.addMonitor(WelcomeActivity.class.getName(), null, true);
                scenario.onActivity(activity -> {
                    assertFalse(activity.findViewById(R.id.content).isShown());
                    assertTrue(activity.findViewById(R.id.cancel_analysis).performClick());
                    assertTrue(activity.isFinishing());
                });
                assertEquals("Cancel did not return to the projects", 1, welcome.getHits());
            } finally {
                fixture.release.countDown();
                if (welcome != null) instrumentation.removeMonitor(welcome);
            }
        }
    }

    private static void assertOriginalPseudoC(WorkspaceActivity activity, String expected) {
        assertEquals("Original workspace", activity.<TextView>findViewById(R.id.title).getText().toString());
        assertTrue(activity.findViewById(R.id.content).isShown());
        assertEquals(Pane.C, activity.<TabLayout>findViewById(R.id.nav).getSelectedTabPosition());
        assertEquals(expected, activity.<TextView>findViewById(R.id.text).getText().toString());
    }

    private static void awaitPseudoC(ActivityScenario<WorkspaceActivity> scenario,
                                     Fixture fixture) throws InterruptedException {
        var status = new AtomicReference<String>();
        awaitView(scenario, activity -> {
            boolean contentShown = activity.findViewById(R.id.content).isShown();
            int textLength = activity.<TextView>findViewById(R.id.text).getText().length();
            status.set("phase=" + fixture.model.state().getValue().phase
                    + ", contentShown=" + contentShown + ", textLength=" + textLength);
            return contentShown && textLength > 0;
        }, 30, status);
    }

    private static void awaitView(ActivityScenario<WorkspaceActivity> scenario,
                                  Predicate<WorkspaceActivity> condition) throws InterruptedException {
        awaitView(scenario, condition, 5, new AtomicReference<>("view did not appear"));
    }

    private static void awaitView(ActivityScenario<WorkspaceActivity> scenario,
                                  Predicate<WorkspaceActivity> condition, int timeoutSeconds,
                                  AtomicReference<String> status) throws InterruptedException {
        var observed = new AtomicBoolean();
        long timeout = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSeconds);
        do {
            scenario.onActivity(activity -> observed.set(condition.test(activity)));
            if (observed.get()) return;
            Thread.sleep(30);
        } while (System.nanoTime() < timeout);
        fail("The workspace did not show the expected view (" + status.get() + ")");
    }

    private static final class Fixture implements AutoCloseable {
        final Context target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        final RawImportConfig raw = new RawImportConfig("aarch64", 0x1000, 0x1000);
        final String original = "original" + raw.projectSuffix();
        final String blocked = "blocked" + raw.projectSuffix();
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final Path root;
        final String prefix;
        final Context context;
        final SharedPreferences welcome;
        final String previousBetaNotice;
        WorkspaceViewModel model;

        Fixture() throws Exception {
            root = Files.createTempDirectory(target.getCacheDir().toPath(), "mint-open-ui-");
            prefix = root.getFileName() + "-";
            context = new ContextWrapper(target) {
                @Override public Context getApplicationContext() { return this; }
                @Override public File getFilesDir() { return root.toFile(); }
                @Override public SharedPreferences getSharedPreferences(String name, int mode) {
                    if (name.equals("project-" + blocked)) {
                        entered.countDown();
                        try {
                            if (!release.await(20, TimeUnit.SECONDS)) throw new AssertionError("Fixture gate timed out");
                        } catch (InterruptedException failure) {
                            Thread.currentThread().interrupt();
                            throw new AssertionError(failure);
                        }
                    }
                    return target.getSharedPreferences(prefix + name, mode);
                }
            };
            for (String id : new String[]{original, blocked}) {
                Path directory = Files.createDirectories(root.resolve("projects").resolve(id));
                Files.write(directory.resolve("input.bin"), new byte[]{(byte) 0xe0, 0, (byte) 0x80, (byte) 0xd2,
                        (byte) 0xc0, 3, 0x5f, (byte) 0xd6});
                assertTrue(target.getSharedPreferences(prefix + "project-" + id, Context.MODE_PRIVATE).edit()
                        .putString("name", id.equals(original) ? "Original workspace" : "Replacement workspace")
                        .putString("raw_arch", raw.architecture).putLong("raw_base", raw.baseAddress)
                        .putLong("raw_entry", raw.entryAddress).putLong("selected", 0x1000).putInt("pane", Pane.C).commit());
            }
            welcome = target.getSharedPreferences("mint", Context.MODE_PRIVATE);
            previousBetaNotice = welcome.getString("beta_notice_seen", null);
            String version = target.getPackageManager().getPackageInfo(target.getPackageName(), 0).versionName;
            assertTrue(welcome.edit().putString("beta_notice_seen", version).commit());
        }

        void open(WorkspaceActivity activity, String id) {
            model = new ViewModelProvider(activity).get(WorkspaceViewModel.class);
            model.openSavedProject(context, id);
        }

        void awaitVisiblePhase(ActivityScenario<WorkspaceActivity> scenario) throws InterruptedException {
            assertTrue("Replacement did not start", entered.await(5, TimeUnit.SECONDS));
            var details = new AtomicReference<String>();
            try {
                awaitView(scenario, activity -> {
                    TextView phase = activity.findViewById(R.id.opening_phase);
                    boolean stopShown = activity.findViewById(R.id.cancel_analysis).isShown();
                    boolean phaseShown = phase.isShown();
                    details.set("phase=" + phase.getText() + " phaseShown=" + phaseShown + " stopShown=" + stopShown
                            + " lifecycle=" + activity.getLifecycle().getCurrentState() + " model=" + model.state().getValue().phase
                            + " label=" + model.openingPhaseLabel());
                    return phaseShown && phase.getText().toString().equals(activity.getString(R.string.ws_phase_reading_project))
                            && stopShown;
                });
            } catch (AssertionError notShown) {
                throw new AssertionError(details.get(), notShown);
            }
        }

        @Override public void close() throws Exception {
            release.countDown();
            assertTrue(welcome.edit().putString("beta_notice_seen", previousBetaNotice).commit());
            if (model != null) assertTrue(model.worker().awaitTermination(15, TimeUnit.SECONDS));
            ProjectFolderRule.await();
            for (String id : new String[]{original, blocked}) target.deleteSharedPreferences(prefix + "project-" + id);
            target.deleteSharedPreferences(prefix + "projects");
            try (Stream<Path> files = Files.walk(root)) {
                for (Path path : files.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(path);
            }
        }
    }
}
