// Coverage-guided fuzz target for the debugger protocol front end.
//
// A stub or adapter is an untrusted peer: it answers with arbitrary bytes and
// may claim anything. Three branches share one corpus:
//   0 — the raw input is the server stream, RSP backend;
//   1 — the raw input is the server stream, DAP backend;
//   2 — the input is wrapped in a valid `initialize` DAP envelope, so mutation
//       lands inside the JSON body instead of destroying the framing;
//   3 — the input is an RSP XML document (library list or target description).
//
// The transport itself is in-memory and deadline bounded; the operations after
// connect are a fixed bounded sequence, so the input alone decides the outcome.
//
// Seed corpus: fuzz/corpus/protocol. Declared limits: see fuzz/driver.py.

#include <algorithm>
#include <cstdint>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "fuzz_common.h"
#include "mint/debug/debugger.h"
#include "mint/debug/rsp_modules.h"
#include "mint/debug/rsp_target_description.h"

namespace {
using namespace mint;

// Serves the input and records what the client sent. Deadlines must stay inside
// the documented 1..30000 ms window or the client rejects the connection before
// parsing anything.
// `closed` outlives the transport, because the client destroys the transport on
// disconnect and on a failed connect; reading a member afterwards would be a
// use-after-free in the harness itself.
struct Flags { bool closed = false; };

class MemoryTransport final : public DebuggerTransport {
public:
    MemoryTransport(const std::uint8_t* data, std::size_t size, Flags* flags) : data_(data), size_(size), flags_(flags) {}
    Status readSome(u8* out, size_t capacity, size_t* count, u64 deadline) override {
        fuzz::check(deadline > debuggerMonotonicMs() && deadline - debuggerMonotonicMs() <= 30000, "read deadline is bounded");
        if (at_ == size_) return Status::error(ErrorCode::kIoError, "end of fuzz stream");
        const auto takeCount = std::min({capacity, size_ - at_, std::size_t{7}});
        std::copy_n(data_ + at_, takeCount, out);
        at_ += takeCount;
        *count = takeCount;
        return Status::success();
    }
    Status writeSome(const u8* out, size_t size, size_t* count, u64 deadline) override {
        fuzz::check(deadline > debuggerMonotonicMs() && deadline - debuggerMonotonicMs() <= 30000, "write deadline is bounded");
        written_.append(reinterpret_cast<const char*>(out), size);
        *count = size;
        return Status::success();
    }
    void close() override { flags_->closed = true; }

private:
    const std::uint8_t* data_;
    std::size_t size_;
    Flags* flags_;
    std::size_t at_ = 0;
    std::string written_;
};

void follow(DebuggerClient& client, fuzz::Pick& pick) {
    // Bounded session; every call is safe on a disconnected client by contract.
    for (unsigned step = 0; step < 8; ++step) {
        const auto disconnected = client.snapshot().state == DebuggerState::kDisconnected;
        std::vector<DebuggerThread> threads;
        std::vector<DebuggerRegister> registers;
        std::vector<u8> memory;
        std::vector<DebuggerModule> modules;
        std::vector<DebuggerFrame> frames;
        Address address = 0;
        Status status;
        switch (pick.next(8)) {
            case 0: status = client.threads(&threads); break;
            case 1: status = client.readRegisters(&registers); break;
            case 2: status = client.readMemory(0x1000, 1 + pick.next(64), &memory); break;
            case 3: status = client.modules(&modules); break;
            case 4: status = client.stackFrames(8, &frames); break;
            case 5: status = client.programCounter(&address); break;
            case 6: status = client.step(); break;
            default: status = client.interrupt(); break;
        }
        if (status.ok()) {
            fuzz::check(memory.size() <= 64, "memory reply never exceeds the request");
            fuzz::check(frames.size() <= 8, "frame reply honours the cap");
        }
        if (disconnected) fuzz::check(!status.ok(), "a disconnected client rejects operations");
        if (client.snapshot().state == DebuggerState::kRunning) (void)client.waitForStop();
    }
}

std::string wrapped(const std::uint8_t* data, std::size_t size) {
    std::string body(reinterpret_cast<const char*>(data), size);
    const std::string head = "{\"seq\":1,\"type\":\"response\",\"request_seq\":1,\"command\":\"initialize\",\"success\":true,\"body\":";
    return "Content-Length: " + std::to_string(head.size() + body.size() + 1u) + "\r\n\r\n" + head + body + "}";
}

// RSP `qXfer:libraries` and target-description payloads are two independent XML
// readers. Both must reject a hostile document without publishing half a list.
void xml(const std::uint8_t* data, std::size_t size) {
    const std::string text(reinterpret_cast<const char*>(data), size);
    std::vector<DebuggerModule> modules = {{}};
    if (parseRspSvr4Modules(text, &modules).ok()) {
        std::set<std::pair<Address, Address>> identities;
        for (const auto& module : modules) {
            fuzz::check(!module.path.empty(), "SVR4 module carries a path");
            fuzz::check(identities.emplace(module.linkerNamespace, module.linkMap).second, "SVR4 module identity is unique");
        }
    } else {
        fuzz::check(modules.size() == 1, "rejected SVR4 list leaves the output unchanged");
    }
    std::vector<DebuggerModule> plain = {{}};
    if (parseRspModules(text, &plain).ok()) {
        for (const auto& module : plain) {
            fuzz::check(!module.id.empty(), "advertised module carries an id");
            fuzz::check(!module.segmentBases.empty() || !module.sectionBases.empty(), "advertised module carries bases");
        }
    } else {
        fuzz::check(plain.size() == 1, "rejected library list leaves the output unchanged");
    }
    const RspTargetXmlFetcher fetch = [&](const std::string&, std::string* out) {
        *out = text;
        return Status::success();
    };
    std::vector<DebuggerRegisterSpec> registers;
    if (readRspTargetDescription(fetch, &registers).ok()) {
        for (const auto& spec : registers) fuzz::check(!spec.name.empty() && spec.bits != 0, "register spec is named and sized");
    }
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 2) return 0;
    const auto branch = data[0] % 4;
    const auto* payload = data + 1;
    const auto payloadSize = size - 1;
    if (branch == 3) { xml(payload, payloadSize); return 0; }
    std::string envelope;
    if (branch == 2) envelope = wrapped(payload, payloadSize);
    const auto* stream = branch == 2 ? reinterpret_cast<const std::uint8_t*>(envelope.data()) : payload;
    const auto streamSize = branch == 2 ? envelope.size() : payloadSize;

    fuzz::Pick pick(payload, payloadSize);
    DebuggerClient client;
    Flags flags;
    auto transport = std::unique_ptr<MemoryTransport>(new MemoryTransport(stream, streamSize, &flags));
    DebuggerOptions options;
    options.timeoutMs = 3000;

    const auto status = client.connect(std::unique_ptr<DebuggerTransport>(std::move(transport)),
                                       branch == 1 ? DebuggerBackend::kLldbDap : DebuggerBackend::kGdbRemote, options);
    if (!status.ok()) {
        fuzz::check(client.snapshot().state == DebuggerState::kDisconnected, "failed connect stays disconnected");
        fuzz::check(flags.closed, "failed connect closes the transport");
        return 0;
    }
    fuzz::check(client.snapshot().state != DebuggerState::kDisconnected, "accepted connect leaves disconnected");
    follow(client, pick);
    client.disconnect();
    fuzz::check(flags.closed, "disconnect closes the transport");
    fuzz::check(client.snapshot().state == DebuggerState::kDisconnected, "disconnect publishes the disconnected state");
    return 0;
}
