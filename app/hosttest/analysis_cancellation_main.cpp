// PERF-04, PERF-05, UX-06. Drive real Session calls. Only the host test runs, never the inputs.
#include "mint/session.h"
#include "mint/base/analysis_budget.h"
#include "program_fresh_oracle.h"
#include "program_save_test_hook.h"
#include "session_edit_test_hook.h"

#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <iterator>
#include <zlib.h>

namespace {
using namespace mint;
namespace fs = std::filesystem;
using Phase = Session::AnalysisPhase;
using namespace std::chrono_literals;

void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

struct Fixtures {
    fs::path root;
    Fixtures() {
        auto name = (fs::temp_directory_path() / "mint-stop-XXXXXX").string();
        require(mkdtemp(name.data()) != nullptr, "create test directory");
        root = name;
    }
    ~Fixtures() { std::error_code ignored; fs::remove_all(root, ignored); }

    std::string write(const char* name, const std::string& bytes) const {
        std::ofstream file(root / name, std::ios::binary);
        file.write(bytes.data(), bytes.size());
        file.close();
        require(file.good(), "write fixture");
        return (root / name).string();
    }
    bool staging() const {
        for (const auto& file : fs::directory_iterator(root))
            if (file.path().filename().string().find(".tmp.") != std::string::npos) return true;
        return false;
    }
};

std::string read(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    require(file.good(), "read fixture");
    return {std::istreambuf_iterator<char>(file), {}};
}

void checkStop(const Session& session, const Status& status, const char* site) {
    require(status.code() == ErrorCode::kCancelled, site);
    require(!session.analyzed() && session.analysisPhase() != Phase::kReady, "cancelled session published");
    cancellation::checkpoint();  // The previous scope must have gone away.
    std::cout << "cancelled " << site << '\n';
}

void parser(const Fixtures& files) {
    std::string dex(1024 * 1024, '\0');
    dex.replace(0, 7, "dex\n035");
    auto put = [&](size_t at, u32 value) {
        for (unsigned i = 0; i != 4; ++i) dex[at+i] = static_cast<char>(value >> (8*i));
    };
    put(32, dex.size());
    put(36, 112);
    put(40, 0x12345678);
    put(8, adler32(1, reinterpret_cast<const Bytef*>(dex.data() + 12), dex.size() - 12));
    const auto path = files.write("classes.dex", dex);
    Session session;
    unsigned polls = 0;
    auto status = session.openPath(path, [&] { return ++polls == 7; });
    checkStop(session, status, "DEX checksum");
    require(!session.analyze().ok(), "partial DEX was usable");
    require(session.openPath(path).ok() && session.analyze().ok(), "retry after parser stop");
}

void candidate(const Fixtures& files, const std::string& demo) {
    const auto image = files.write("input.bin", std::string(512 * 1024, '\0'));
    const auto path = (files.root / "first.mint").string();
    Session session;
    require(session.openRawPath(image, Arch::kAArch64, 0x1000, 0x1000).ok(), "open raw image");
    unsigned polls = 0;
    auto status = session.attachProject(path, [&] { return ++polls == 16; });
    checkStop(session, status, "project fingerprint");
    require(!fs::exists(path) && session.program().path().empty(), "abandoned project published");
    require(session.attachProject(path).ok(), "retry project attach");
    require(session.setSourceRoot("/src", files.root.string()).ok(), "source mapping");
    const auto saved = read(path);
    polls = 0;
    const auto replacement = (files.root / "new.mint").string();
    status = session.attachProject(replacement, [&] { return ++polls == 16; });
    checkStop(session, status, "replacement project");
    require(session.program().path() == path && !fs::exists(replacement) && read(path) == saved,
            "previous project lost");
    require(session.sourceRoots().size() == 1 && session.sourceRoots().front().to == files.root.string(),
            "source folder lost on stop");

    require(session.openPath(demo).ok(), "open demo");
    status = session.analyze([&] { return session.analysisPhase() == Phase::kFinalizing; });
    checkStop(session, status, "ELF finalization");
    require(session.reanalyze().ok() && session.analyzed(), "retry after finalization");
}

void discovery(const Fixtures& files) {
    std::string bytes;
    for (unsigned i = 0; i < 16384; ++i) bytes.append("\x1f\x20\x03\xd5", 4);
    bytes.append("\xc0\x03\x5f\xd6", 4);
    const auto image = files.write("discovery.bin", bytes);
    Session session;
    require(session.openRawPath(image, Arch::kAArch64, 0x1000, 0x1000).ok(), "open discovery fixture");
    std::promise<void> reached, resume;
    auto ready = reached.get_future(), released = resume.get_future();
    auto worker = std::async(std::launch::async, [&] {
        unsigned polls = 0;
        return session.analyze([&] {
            if (session.analysisPhase() == Phase::kDiscovering && ++polls == 4) {
                reached.set_value();
                released.wait();
            }
            return false;
        });
    });
    bool started = ready.wait_for(5s) == std::future_status::ready;
    session.requestCancel();
    resume.set_value();
    require(started, "discovery checkpoint not reached");
    require(worker.wait_for(5s) == std::future_status::ready, "worker did not stop");
    checkStop(session, worker.get(), "cross-thread discovery");
    require(session.reanalyze().ok() && session.analyzed(), "retry after discovery");
}

void manualRefresh(const Fixtures& files) {
    // A conditional and two exits make a zero CFG edge budget a real failure.
    const auto image=files.write("manual.bin",std::string("\x40\x00\x00\xb4\xc0\x03\x5f\xd6\xc0\x03\x5f\xd6",12));
    const auto project=(files.root/"manual.mint").string();
    auto open=[&](Session& s) { return s.openRawPath(image,Arch::kAArch64,0x1000,0x1000); };
    Session session;
    require(open(session).ok() && session.attachProject(project).ok() && session.analyze().ok() &&
            session.analyzer().stats().edges>0,"open manual refresh fixture");
    require(session.editAnnotation(0x1000,"comment","kept").ok() &&
            session.editAnnotation(0x1000,"name","later").ok() && session.undoEdit(false).ok(),
            "prepare both history directions");
    const auto before=testing::analysisSnapshot(session), disk=read(project), cache=read(project+".analysis");
    const auto revision=session.program().revision();
    auto unchanged=[&] {
        require(session.analyzed() && session.analysisPhase()==Phase::kReady && session.progress()==100 &&
                !session.cancellationRequested(),"previous analysis unavailable after manual refresh");
        require(read(project)==disk && !files.staging() && session.program().revision()==revision &&
                session.undoDepth()==1 && session.redoDepth()==1,"manual refresh changed the overlay or history");
        require(testing::analysisSnapshot(session)==before,"manual refresh lost published results");
    };
    session.requestCancel();
    require(session.reanalyzeCurrent().code()==ErrorCode::kCancelled,"manual refresh forgot an early stop");
    unchanged();
    for(auto phase:{Phase::kDiscovering,Phase::kFinalizing,Phase::kSavingCache}) {
        const auto status=session.reanalyzeCurrent([&] {
            require(session.progress()<100,"manual refresh reported 100 before publication");
            require(session.analysisPhase()!=Phase::kRestoringCache,"manual refresh used a warm snapshot");
            return session.analysisPhase()==phase && (phase!=Phase::kSavingCache || files.staging());
        });
        require(status.code()==ErrorCode::kCancelled && read(project+".analysis")==cache,"manual stop changed cache");
        unchanged();
    }
    {
        auto limits=budget::limits();
        limits.edges=0;
        budget::Scope cap(limits);
        const auto status=session.reanalyzeCurrent();
        require(status.code()==ErrorCode::kTooLarge && status.message().find("CFG edges")!=std::string::npos,
                "manual refresh lost its resource diagnostic");
    }
    unchanged();
    require(session.discardDerivedCache().ok() && !fs::exists(project+".analysis"),"discard cache before manual refresh");
    const auto status=session.reanalyzeCurrent([&] { return session.analysisPhase()==Phase::kSavingCache && files.staging(); });
    require(status.code()==ErrorCode::kCancelled && !fs::exists(project+".analysis"),"stop republished discarded cache");
    unchanged();
    require(session.reanalyzeCurrent().ok() && testing::hasAnalysisMode(session,"full") &&
            fs::exists(project+".analysis"),"manual retry did not rebuild the cache");
    unchanged();
    require(testing::matchesFreshAnalysis(session,project,open).ok(),"manual refresh differs from fresh analysis");
    Session reopened;
    require(open(reopened).ok() && reopened.attachProject(project).ok() && reopened.analyze().ok() &&
            testing::hasAnalysisMode(reopened,"restored") && testing::analysisSnapshot(reopened)==before,
            "warm reopen after manual retry");
    require(session.undoEdit(true).ok() && session.annotation(0x1000,"name")=="later","redo after manual refresh");
    std::cout<<"manual refresh stops, progress, budget refusal, cache discard, retry and redo passed\n";
}

void edits(const Fixtures& files) {
    constexpr Address entry=0x1000;
    // mov x0,#7; nop; ret. A changed immediate keeps the body, an earlier
    // return changes its membership and requires full discovery.
    const auto image=files.write("edit.bin",std::string("\xe0\x00\x80\xd2\x1f\x20\x03\xd5\xc0\x03\x5f\xd6",12));
    const auto project=(files.root/"edit.mint").string();
    auto open=[&](Session& s) { return s.openRawPath(image,Arch::kAArch64,entry,entry); };
    Session session;
    require(open(session).ok() && session.attachProject(project).ok() && session.analyze().ok(),"open edit fixture");
    auto equivalent=[&] {
        const auto result=testing::matchesFreshAnalysis(session,project,open);
        if (!result.ok()) throw std::runtime_error(result.toString());
    };
    auto immediate=[&] { return session.editAnnotation(entry,"patch","20 01 80 d2"); };
    auto topology=[&] { return session.editAnnotation(entry+4,"patch","c0 03 5f d6"); };
    auto stop=[&](auto action, testing::SessionEditHooks hooks, const char* reason) {
        const auto before=testing::analysisSnapshot(session), disk=read(project), cache=read(project+".analysis");
        const auto revision=session.program().revision();
        const auto undo=session.undoDepth(), redo=session.redoDepth();
        testing::setSessionEditHooks(std::move(hooks));
        const auto status=action();
        testing::setSessionEditHooks({});
        require(status.code()==ErrorCode::kCancelled && status.message().find(reason)!=std::string::npos,reason);
        require(session.analyzed() && session.analysisPhase()==Phase::kReady && session.progress()==100 &&
                !session.cancellationRequested(),"cancelled edit did not restore a ready session");
        require(read(project)==disk && read(project+".analysis")==cache && !files.staging(),"abandoned edit published");
        require(session.program().revision()==revision && session.undoDepth()==undo && session.redoDepth()==redo,
                "cancelled edit changed revision or history");
        require(testing::analysisSnapshot(session)==before,"stale analysis after edit cancellation");
        equivalent();
    };
    testing::SessionEditHooks early{[&](const std::string&) { session.requestCancel(); return true; }};
    stop(immediate,early,"patch reanalysis cancelled");
    stop([&] { return session.editAnnotation(entry+4,"function","code"); },early,"analysis cancelled");
    stop(immediate,{{},[&] { return session.analysisPhase()==Phase::kFinalizing; }},"patch reanalysis cancelled");
    require(immediate().ok() && testing::hasAnalysisMode(session,"incremental"),"retry incremental edit");
    equivalent();
    const testing::SessionEditHooks staged{{},[&] { return session.analysisPhase()==Phase::kSavingCache && files.staging(); }};
    stop(topology,staged,"full fallback cancelled: patched function flow topology changed");
    require(topology().ok() && testing::hasAnalysisMode(session,"full") &&
            session.analysisStatusText().find("reason=patched function flow topology changed")!=std::string::npos,
            "full fallback reason hidden");
    equivalent();
    stop([&] { return session.undoEdit(false); },staged,"full fallback cancelled");
    require(session.undoEdit(false).ok(),"retry undo after stop");
    stop([&] { return session.undoEdit(true); },staged,"full fallback cancelled");
    require(session.undoEdit(true).ok(),"retry redo after stop");
    session.requestCancel();  // A stop issued too late for the accepted edit.
    session.finishEditCancellation();
    require(!session.cancellationRequested() && session.undoEdit(false).ok(),"late stop poisoned the next operation");
    equivalent();
    Session reopened;
    require(open(reopened).ok() && reopened.attachProject(project).ok() && reopened.analyze().ok() &&
            testing::hasAnalysisMode(reopened,"restored") && testing::analysisSnapshot(reopened)==testing::analysisSnapshot(session),
            "reopen after cancelled edits");

    // Stop between the cache rename and the last publication checkpoint. A
    // valid snapshot for the abandoned edit must miss on the next open.
    const auto committed=read(project), cache=read(project+".analysis");
    bool stagedOnce=false;
    testing::setSessionEditHooks({{},[&] {
        if(session.analysisPhase()!=Phase::kSavingCache) return false;
        if(files.staging()) stagedOnce=true;
        else if(stagedOnce) return true;
        return false;
    }});
    const auto late=topology();
    testing::setSessionEditHooks({});
    require(late.code()==ErrorCode::kCancelled && read(project)==committed && read(project+".analysis")!=cache,
            "stop after cache publication");
    Session recovered;
    require(open(recovered).ok() && recovered.attachProject(project).ok() && recovered.analyze().ok() &&
            testing::hasAnalysisMode(recovered,"full") && testing::analysisSnapshot(recovered)==testing::analysisSnapshot(session),
            "cache from the abandoned revision survived reopen");

    // If even rewriting the original overlay fails, callers must learn that
    // rollback failed. They cannot retry on a supposedly ready session.
    testing::setSessionEditHooks({[&](const std::string&) {
        testing::setProgramSaveHooks({[](int,const void*,size_t) -> ssize_t { errno=ENOSPC; return -1; }});
        session.requestCancel();
        return true;
    }});
    const auto lost=topology();
    testing::setProgramSaveHooks({});
    testing::setSessionEditHooks({});
    require(lost.code()==ErrorCode::kInternalError && lost.message().find("previous revision not restored")!=std::string::npos &&
            !session.analyzed() && session.analysisPhase()==Phase::kIdle && testing::hasAnalysisMode(session,"unavailable"),
            "rollback write error reported as an ordinary cancellation");
    std::cout<<"edit, fallback, staged cache, undo and redo stopped and retried against fresh analysis\n";
}

// One fresh process per sample. 100 AArch64 functions with 1,000 or 10,000 instructions
// each. The entry calls 99 arithmetic leaves. A shortened leaf forces fallback.
void profileEdits(const Fixtures& files,unsigned length) {
    using Clock=std::chrono::steady_clock;
    auto ms=[](auto start) { return std::chrono::duration<double,std::milli>(Clock::now()-start).count(); };
    constexpr Address entry=0x1000;
    const Address leaf=entry+4*length;
    std::string bytes;
    auto word=[&](u32 value) { for(unsigned i=0;i!=4;++i) bytes.push_back(static_cast<char>(value>>(8*i))); };
    for(unsigned f=0;f!=100;++f) {
        for(unsigned i=0;i!=length-1;++i) {
            if(!f && !i) word(0xa9bf7bfdu);  // stp x29,x30,[sp,#-16]!
            else if(!f && i<=99) word(0x94000000u+length*i-i);  // bl leaf
            else if(!f && i==length-2) word(0xa8c17bfdu);  // ldp x29,x30,[sp],#16
            else if(!i) word(0xd28000e0u);  // mov x0,#7
            else if(i%100==0) word(0xb4000041u);  // cbz x1,.+8
            else word(0x91000400u);  // add x0,x0,#1
        }
        word(0xd65f03c0u);  // ret
    }
    const auto image=files.write("profile.bin",bytes);
    const auto project=(files.root/"profile.mint").string();
    auto open=[&](Session& s) {
        require(s.openRawPath(image,Arch::kAArch64,entry,entry).ok() && s.attachProject(project).ok() && s.analyze().ok(),
                "open synthetic profile");
    };
    auto start=Clock::now();
    Session session;
    open(session);
    const double cold=ms(start);
    require(testing::hasAnalysisMode(session,"full") && session.analyzer().stats().instructions==100*length &&
            session.analyzer().stats().functions==100 && session.analyzer().stats().edges>0,"unexpected synthetic analysis profile");
    start=Clock::now();
    require(session.editAnnotation(leaf,"patch","20 01 80 d2").ok(),"profile immediate");
    const double incremental=ms(start);
    require(testing::hasAnalysisMode(session,"incremental"),"incremental profile fell back");
    const auto committed=read(project);
    auto change=[&] { return session.editAnnotation(leaf+4,"patch","c0 03 5f d6"); };
    std::promise<void> reached,resume;
    auto ready=reached.get_future(),released=resume.get_future();
    auto worker=std::async(std::launch::async,[&] {
        unsigned polls=0;
        testing::setSessionEditHooks({{},[&] {
            // Only full discovery starts progress at 10. Hold one checkpoint
            // inside that pass until the caller has issued the real stop.
            if(session.analysisPhase()==Phase::kDiscovering && session.progress()==10 && ++polls==32) {
                reached.set_value();
                released.wait();
            }
            return false;
        }});
        return change();
    });
    const bool started=ready.wait_for(15s)==std::future_status::ready;
    start=Clock::now();
    session.requestCancel();
    resume.set_value();
    const auto stopped=worker.get();
    const double cancel=ms(start);
    require(started && stopped.code()==ErrorCode::kCancelled &&
            stopped.message().find("full fallback cancelled")!=std::string::npos &&
            session.analyzed() && session.analysisPhase()==Phase::kReady && read(project)==committed &&
            session.analyzer().stats().instructions==100*length && session.undoDepth()==1,"stop during full fallback");
    start=Clock::now();
    require(change().ok(),"retry profiled fallback");
    const double fallback=ms(start);
    require(testing::hasAnalysisMode(session,"full") && session.analyzer().functionAt(leaf) &&
            session.analyzer().functionAt(leaf)->instructions.size()==2,"profile fallback result");
    start=Clock::now();
    Session reopened;
    open(reopened);
    const double warm=ms(start);
    require(testing::hasAnalysisMode(reopened,"restored") && reopened.analyzer().stats().instructions==
            session.analyzer().stats().instructions,"profile warm reopen");
    std::cout<<cold<<','<<incremental<<','<<cancel<<','<<fallback<<','<<warm<<'\n';
}

void cache(const Fixtures& files) {
    const auto image = files.write("return.bin", std::string("\xc0\x03\x5f\xd6", 4));
    const auto path = (files.root / "cache.mint").string();
    auto open = [&](Session& session) {
        require(session.openRawPath(image, Arch::kAArch64, 0x1000, 0x1000).ok(), "open cache image");
        require(session.attachProject(path).ok(), "attach cache project");
    };
    Session session;
    open(session);
    const auto saved = read(path);
    // A cache miss forces a new temporary file. Stop before its atomic rename.
    const auto cachePath = files.write("cache.mint.analysis", "previous revision");
    auto status = session.analyze([&] { return session.analysisPhase() == Phase::kSavingCache && files.staging(); });
    checkStop(session, status, "staged cache write");
    require(!files.staging() && read(path) == saved && read(cachePath) == "previous revision", "cache rollback");
    require(session.reanalyze().ok(), "cache retry");
    const auto warm = read(cachePath);
    require(warm != "previous revision", "valid cache was not written");

    Session restored;
    open(restored);
    unsigned polls = 0;
    status = restored.analyze([&] { return restored.analysisPhase() == Phase::kRestoringCache && ++polls == 2; });
    checkStop(restored, status, "warm cache read");
    require(read(path) == saved && read(cachePath) == warm && !files.staging(), "cache read changed disk");
    Session retry;
    open(retry);
    require(retry.analyze().ok() && retry.analysisStatusText().find("mode=restored") != std::string::npos,
            "fresh session did not restore cache");
}
}  // namespace

int main(int argc, char** argv) try {
    require(argc == 2, "supply the Mint demo path");
    Fixtures files;
    const std::string mode=argv[1];
    if (mode=="--profile-edits" || mode=="--profile-edits-large") {
        profileEdits(files, mode=="--profile-edits" ? 1000 : 10000);
        return 0;
    }
    parser(files);
    candidate(files, argv[1]);
    discovery(files);
    manualRefresh(files);
    edits(files);
    cache(files);
    std::cout << "analysis cancellation, cleanup and retry passed\n";
    return 0;
} catch (const std::exception& failure) {
    std::cerr << "analysis cancellation: " << failure.what() << '\n';
    return 1;
}
