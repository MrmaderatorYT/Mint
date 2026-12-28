# UX-09 · In-app help and lesson reference

The workspace Help button and the Learn tab reference share the same 24 topics. The latter opens the nine workspace views directly. The heading reads the installed Mint version from the package. The Android resources in `app/src/main/res/values/help.xml` and `app/src/main/res/values-uk/help.xml` contain a title, answer, illustrative example and interpretation per topic.

## Checks against the implementation

- Compared the entry points with `WelcomeActivity`, `LearnCatalog`, `WorkspaceActivity.pickFile` and `Session::finishOpen`. Replaced the obsolete bundled-example button with Learn → chapter → lesson → Open lesson. APK support is limited to the root classes.dex outside the 1.0 scope.
- Compared the menu paths with `ProjectActions`, the localized workspace labels and the actual handlers. Corrected the Ukrainian tab and command names. Covered analysis cache discard, report export, external debug metadata, plugin permissions and the limits of isolated execution.
- Compared the new guidance with `WorkspaceActivity.showPseudoDiagnostics`, `SupportMatrix.details`, project persistence and archive handling. Unknown effects cannot safely be assumed absent. A reader can follow a partial result to the instruction and compare the listing, IR and graph. The example separates bytes and imported metadata from user annotations and inferred types.
- Covered local edits, session-only undo, independent restoration and recovery after a failed backup. The guide distinguishes operation support from the status of a specific analysis stage and explains the search result cap.
- A source check found no generic “not implemented” or “не реалізовано” response in Mint’s Android UI code and localized resources. This check alone cannot establish that every action responds in every workspace state.

## Verification

An XML check parsed both languages, confirmed 24 entries in each of the four arrays and matched the referenced controls against their localized strings. The existing 20-item test initially failed after the expansion. The updated `app/src/test/java/com/ccs/mint/ui/WorkspaceHelpTest.java` checks the actual resource counts, one route per topic, nonempty answers, missing translations, placeholder text and references to current controls.

`app/src/androidTest/java/com/ccs/mint/ui/WorkspaceHelpDeviceTest.java` enters from the lesson catalog, verifies the version and initial expansion, opens and closes all answers, checks each example and explanation, and checks that switching and collapsing groups hides the previous choices. Companion tests in `LearnLessonDeviceTest` cover both languages and the targets in the 25 bundled ELF fixtures. `LearnCourseDeviceTest` covers chapter navigation, search, progress and a correct and incorrect response.

## Device evidence

On the SM-T720, Android 15 arm64, the isolated 0.9 Preview build passed the English reference test and the lesson and course suites, including the English and Ukrainian content checks. The first test tapped an animating section header and the previous group remained visible. The corrected test activates the section button directly, asserts the previous group is hidden, then uses touch for the 24 topic buttons and close actions. The supporting JVM run passed 162 tests including five page-budget tests. This does not qualify touch on a moving header or all six optimized-build journeys.
