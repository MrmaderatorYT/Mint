#include "mint/debug/debugger.h"
#include "mint/debug/rsp_modules.h"
#include "mint/debug/rsp_target_description.h"
#include <algorithm>
#include <cstring>
#include <cstdlib>
#include <iostream>
#include <map>
using namespace mint;
namespace {
unsigned checks=0;
void require(bool good,const char* text){++checks;if(!good){std::cerr<<"debug portability: "<<text<<'\n';std::exit(1);}}
std::string packet(const std::string& body){unsigned checksum=0;for(unsigned char c:body)checksum=(checksum+c)&255;const char* digits="0123456789abcdef";return "$"+body+"#"+digits[checksum>>4]+digits[checksum&15];}
struct Trace {std::string incoming,outgoing;size_t position=0,fragment=1;bool closed=false;};
class Wire:public DebuggerTransport {
public:explicit Wire(std::shared_ptr<Trace> trace):trace_(std::move(trace)){}
Status readSome(u8* out,size_t capacity,size_t* count,u64)override{if(trace_->position==trace_->incoming.size())return Status::error(ErrorCode::kIoError,"fixture exhausted");*count=std::min({capacity,trace_->fragment,trace_->incoming.size()-trace_->position});std::memcpy(out,trace_->incoming.data()+trace_->position,*count);trace_->position+=*count;return Status::success();}
Status writeSome(const u8* data,size_t size,size_t* count,u64)override{*count=std::min(size,trace_->fragment);trace_->outgoing.append(reinterpret_cast<const char*>(data),*count);return Status::success();}
void close()override{trace_->closed=true;}
private:std::shared_ptr<Trace> trace_;
};
std::string handshake(const std::string& feature){return "+"+packet("PacketSize=4000;"+feature)+"+"+packet("vCont;c;s")+"+"+packet("T05thread:2;");}
void parser(){
    std::vector<DebuggerModule> modules;
    const std::string xml="<?xml version='1.0'?><!DOCTYPE library-list SYSTEM 'gdb-target.dtd'><library-list version='1.0'><library name='C:\\lib\\a&amp;b.dll'><segment address='0xffffffffffffffff'/><segment address='0x2000'/></library><library name='object.o'><section address='0'/><section address='4096'/></library></library-list>";
    require(parseRspModules(xml,&modules).ok()&&modules.size()==2,"generic module XML");
    require(modules[0].name=="a&b.dll"&&modules[0].segmentBases==std::vector<Address>({~Address{0},0x2000})&&modules[1].sectionBases==std::vector<Address>({0,4096}),"exact Windows path and segment/section base evidence");
    require(modules[0].start==kNoAddress&&modules[0].end==kNoAddress&&!modules[0].hasSvr4,"base addresses do not invent mapped ranges or load bias");
    for(const auto* bad:{"<library-list version='2.0'/>","<library-list><library name='x'/></library-list>","<library-list><library name='x'></library></library-list>","<library-list><library name='x'><segment address='1'/><section address='2'/></library></library-list>",
        "<library-list><library name='x'><segment address='0x10000000000000000'/></library></library-list>","<library-list><library name='&file;'><segment address='1'/></library></library-list>","<library-list><library name='x'><segment address='1' address='2'/></library></library-list>",
        "<library-list><library name='x'><segment address='1'></segment></library></library-list>","<library-list><library name='x'><segment address='1'/></wrong></library-list>","<library-list/><library-list/>","<!DOCTYPE library-list [<!ENTITY file SYSTEM 'file:///private'>]><library-list/>"})
        require(!parseRspModules(bad,&modules).ok()&&modules.size()==2&&modules[0].name=="a&b.dll","malformed library XML leaves old inventory intact");
    std::string excessive="<library-list><library name='x'>";for(unsigned n=0;n<4097;++n)excessive+="<segment address='1'/>";excessive+="</library></library-list>";
    require(!parseRspModules(excessive,&modules).ok(),"per-library base budget");
    require(!parseRspModules(std::string(1024*1024+1,' '),&modules).ok(),"input byte budget");
    require(parseRspModules("<library-list/>",&modules).ok()&&modules.empty(),"default version and empty library inventory");
}
void transport(){
    const std::string xml="<library-list><library name='/lib/a'><segment address='0x1234'/></library><library name='b.o'><section address='0x9876'/></library></library-list>";
    for(size_t fragment:{1u,7u,4096u}){
        auto trace=std::make_shared<Trace>();trace->fragment=fragment;trace->incoming=handshake("qXfer:libraries:read+");
        for(size_t offset=0;offset<xml.size();offset+=53){const auto part=xml.substr(offset,53);trace->incoming+="+"+packet(std::string(offset+part.size()==xml.size()?"l":"m")+part);}
        DebuggerClient client;require(client.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote).ok(),"generic RSP capability connect");
        std::vector<DebuggerModule> modules;require(client.modules(&modules).ok()&&modules.size()==2,"fragmented generic library inventory");
        require(trace->outgoing.find("qXfer:libraries:read::35,400")!=std::string::npos&&trace->outgoing.find("libraries-svr4")==std::string::npos,"generic inventory uses byte offsets and advertised packet family");
        Address mapped=123;require(!client.runtimeToImage(0x1234,&mapped).ok()&&mapped==123,"library base never creates an automatic image mapping");
    }
    for(const auto& body:{std::string("<library-list><library name='x'/></library-list>"),std::string("<library-list>\xff</library-list>")}){
        auto trace=std::make_shared<Trace>();trace->incoming=handshake("qXfer:libraries:read+")+"+"+packet("l"+body);DebuggerClient client;
        require(client.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote).ok(),"hostile module connect");
        std::vector<DebuggerModule> modules(1);modules[0].name="keep";require(!client.modules(&modules).ok()&&modules[0].name=="keep"&&trace->closed,"hostile/invalid UTF-8 response disconnects without publishing");
    }
    auto trace=std::make_shared<Trace>();trace->incoming=handshake("");DebuggerClient client;require(client.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote).ok(),"missing capability connect");
    std::vector<DebuggerModule> modules(1);require(!client.modules(&modules).ok()&&trace->position==trace->incoming.size()&&!trace->closed,"unsupported capability does not send speculative module requests");
}
void endian(){
    for(auto order:{ByteOrder::kLittle,ByteOrder::kBig})for(unsigned width:{4u,8u}){
        auto trace=std::make_shared<Trace>();trace->incoming=handshake("")+"+"+packet("OK")+"+"+packet(width==4?"12345678":"123456789abcdef0");
        DebuggerOptions options;options.registerByteOrder=order;options.registerLayout={{"pc",0,width*8}};DebuggerClient client;
        require(client.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote,options).ok(),"explicit byte-order connect");Address pc=0;
        require(client.programCounter(&pc).ok()&&pc==(order==ByteOrder::kBig?(width==4?0x12345678ull:0x123456789abcdef0ull):(width==4?0x78563412ull:0xf0debc9a78563412ull)),"exact PC honors selected target byte order");
    }
    auto trace=std::make_shared<Trace>();DebuggerOptions options;options.registerByteOrder=static_cast<ByteOrder>(255);DebuggerClient client;
    require(!client.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote,options).ok()&&trace->closed,"invalid byte order rejected before protocol I/O");
}
void multiprocessThreads(){
    auto trace=std::make_shared<Trace>();
    trace->fragment=3;
    trace->incoming="+"+packet("PacketSize=4000;multiprocess+")+"+"+packet("vCont;c;s")+"+"+packet("T05thread:p1.2;")
        +"+"+packet("mp1.2,p2.2")+"+"+packet("l")
        +"+"+packet("mp1.2,p2.2")+"+"+packet("l")+"+"+packet("OK")
        +"+"+packet("OK")+"+"+packet("01020304")
        +"+"+packet("OK")+"+"+packet("aabb")
        +"+"+packet("OK")+"+"+packet("OK")
        +"+"+packet("T05thread:p1.2;")
        +"+"+packet("W00;process:1")
        +"+"+packet("mp2.2")+"+"+packet("l")
        +"+"+packet("mp2.2")+"+"+packet("l")+"+"+packet("OK");
    DebuggerOptions options;options.registerLayout={{"pc",0,32}};DebuggerClient client;
    require(client.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote,options).ok(),"multiprocess negotiation");
    require(client.snapshot().supportsMultiprocess&&client.snapshot().processId==1&&client.snapshot().threadId==2,"qualified stop identity");
    require(trace->outgoing.find(packet("qSupported:swbreak+;vContSupported+;multiprocess+"))!=std::string::npos,"client advertises multiprocess support");
    std::vector<DebuggerThread> threads;require(client.threads(&threads).ok()&&threads.size()==2&&threads[0].selected&&!threads[1].selected&&threads[0].id==threads[1].id&&threads[0].processId==1&&threads[1].processId==2,"equal thread IDs in distinct processes remain distinct");
    require(client.setImageMappings({{0x1000,0x2000,0x100,"test"}}).ok(),"mapping tied to current process");
    require(client.selectThread(2,2).ok()&&client.snapshot().processId==2,"select exact process/thread");
    Address mapped=0;require(!client.imageToRuntime(0x1000,&mapped).ok(),"mapping invalidated on process switch");
    std::vector<DebuggerRegister> regs;require(client.readRegisters(&regs).ok()&&regs.size()==1&&regs[0].name.find("raw-register")!=std::string::npos,"process switch drops prior register layout");
    std::vector<u8> memory;require(client.readMemory(0x10,2,&memory).ok()&&memory==std::vector<u8>({0xaa,0xbb}),"memory uses selected process context");
    require(client.setBreakpoint(0x10,true,4).ok(),"breakpoint uses selected process context");
    require(client.step().ok()&&client.waitForStop().ok()&&client.snapshot().processId==1&&client.snapshot().threadId==2,"step uses pair and stop switches process");
    require(client.resume().ok()&&client.waitForStop().ok()&&client.snapshot().state==DebuggerState::kStopped&&!client.snapshot().threadId,"one process exit does not mark whole multiprocess session exited");
    require(!client.readRegisters(&regs).ok()&&!client.readMemory(0x10,2,&memory).ok()&&!client.resume().ok(),"operations cannot reuse an exited process identity");
    require(client.threads(&threads).ok()&&threads.size()==1&&threads[0].processId==2,"remaining process can be enumerated");
    require(client.selectThread(2,2).ok(),"select remaining process after exit");
    for(const auto* command:{"Hgp2.2","m10,2","Z0,10,4","vCont;s:p2.2","vCont;c:p1.2"})require(trace->outgoing.find(packet(command))!=std::string::npos,"expected qualified operation was sent");
    for(const auto& value:{std::string("p1."),std::string("p.2"),std::string("p0.2"),std::string("p1.0"),std::string("p1.-1"),std::string("p10000000000000000.2"),std::string("p1.2.3")}) {
        auto bad=std::make_shared<Trace>();bad->incoming="+"+packet("PacketSize=4000;multiprocess+")+"+"+packet("vCont;c;s")+"+"+packet("T05thread:"+value+";");DebuggerClient invalid;
        require(!invalid.connect(std::make_unique<Wire>(bad),DebuggerBackend::kGdbRemote).ok()&&bad->closed,"invalid multiprocess stop ID rejected");
    }
    auto unnegotiated=std::make_shared<Trace>();unnegotiated->incoming="+"+packet("PacketSize=4000")+"+"+packet("vCont;c;s")+"+"+packet("T05thread:p1.2;");DebuggerClient invalid;
    require(!invalid.connect(std::make_unique<Wire>(unnegotiated),DebuggerBackend::kGdbRemote).ok()&&unnegotiated->closed,"qualified IDs require negotiated capability");
    auto duplicate=std::make_shared<Trace>();duplicate->incoming="+"+packet("PacketSize=4000;multiprocess+")+"+"+packet("vCont;c;s")+"+"+packet("T05thread:p1.2;")+"+"+packet("mp1.2,p1.2");DebuggerClient badInventory;
    require(badInventory.connect(std::make_unique<Wire>(duplicate),DebuggerBackend::kGdbRemote).ok(),"duplicate inventory fixture connects");
    std::vector<DebuggerThread> preserved(1);preserved[0].name="preserved";require(!badInventory.threads(&preserved).ok()&&preserved.size()==1&&preserved[0].name=="preserved"&&duplicate->closed,"duplicate pair rejects transactionally");
    auto mixed=std::make_shared<Trace>();mixed->incoming="+"+packet("PacketSize=4000;multiprocess+")+"+"+packet("vCont;c;s")+"+"+packet("T05thread:p1.2;")+"+"+packet("mp1.2,2");DebuggerClient ambiguous;
    require(ambiguous.connect(std::make_unique<Wire>(mixed),DebuggerBackend::kGdbRemote).ok(),"mixed inventory fixture connects");
    require(!ambiguous.threads(&preserved).ok()&&preserved[0].name=="preserved"&&mixed->closed,"mixed qualified and unqualified IDs rejected transactionally");
    auto conflict=std::make_shared<Trace>();conflict->incoming="+"+packet("multiprocess+;multiprocess-");DebuggerClient conflicting;
    require(!conflicting.connect(std::make_unique<Wire>(conflict),DebuggerBackend::kGdbRemote).ok()&&conflict->closed,"conflicting capability rejected");
    auto max=std::make_shared<Trace>();max->incoming="+"+packet("PacketSize=4000;multiprocess+")+"+"+packet("vCont;c;s")+"+"+packet("T05thread:pffffffffffffffff.ffffffffffffffff;")+"+"+packet("mpffffffffffffffff.ffffffffffffffff")+"+"+packet("l");DebuggerClient exact;
    require(exact.connect(std::make_unique<Wire>(max),DebuggerBackend::kGdbRemote).ok()&&exact.snapshot().processId==~u64(0)&&exact.snapshot().threadId==~u64(0),"full width process/thread stop IDs retained");
    require(exact.threads(&threads).ok()&&threads.size()==1&&threads[0].selected&&threads[0].processId==~u64(0)&&threads[0].id==~u64(0),"full width IDs retained in inventory");
    exact.disconnect();auto legacy=std::make_shared<Trace>();legacy->incoming="+"+packet("PacketSize=4000")+"+"+packet("vCont;c;s")+"+"+packet("T05thread:2;");
    require(exact.connect(std::make_unique<Wire>(legacy),DebuggerBackend::kGdbRemote).ok()&&!exact.snapshot().supportsMultiprocess&&!exact.snapshot().processId&&exact.snapshot().threadId==2,"reconnect resets capability and process identity");
}
void processSwitchIdentity(){
    auto trace=std::make_shared<Trace>();
    trace->incoming="+"+packet("PacketSize=4000;multiprocess+")+"+"+packet("vCont;c;s")+"+"+packet("T05thread:p1.2;")
        +"+"+packet("OK")+"+"+packet("12345678")
        +"+"+packet("mp1.2,p2.2")+"+"+packet("l")+"+"+packet("OK")
        +"+"+packet("OK")+"+"+packet("aabb")
        +"+"+packet("mp1.2,p2.2")+"+"+packet("l")+"+"+packet("OK");
    DebuggerOptions options;options.registerLayout={{"pc",0,32}};DebuggerClient client;
    require(client.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote,options).ok(),"multiprocess identity connect");
    const auto generation=client.snapshot().targetGeneration;
    require(client.snapshot().identityEstablished&&client.snapshot().processId==1&&client.snapshot().targetGeneration>0,"stop establishes an explicit process identity and generation");
    require(client.setImageMappings({{0x1000,0x7000000ULL,0x100,"fixture"}},"image-digest").ok(),"explicit ASLR mapping is recorded for the current identity");
    require(client.snapshot().activeMappings==1&&client.snapshot().imageId=="image-digest"&&client.snapshot().mappingImageBase==0x1000&&client.snapshot().mappingRuntimeBase==0x7000000ULL,"mapping state carries image and ASLR base");
    Address runtime=0;
    require(client.imageToRuntime(0x1010,&runtime).ok()&&runtime==0x7000010ULL,"image address resolves at the recorded ASLR base");
    std::vector<DebuggerRegister> registers;
    require(client.readRegisters(&registers).ok()&&registers.size()==1&&registers[0].name=="pc","exact layout applied while the process is stable");
    require(client.setImageMappings({{0x1000,0x9000000ULL,0x100,"fixture"}},"image-digest").ok(),"re-map at a new ASLR base");
    require(client.imageToRuntime(0x1010,&runtime).ok()&&runtime==0x9000010ULL,"ASLR base change moves the reported address");
    Address image=0;
    require(client.addressMappingState(0x1010)==DebuggerAddressMappingState::kActive&&client.snapshot().staleMappings==1,"superseded mapping is archived as stale");
    const auto stale=client.runtimeToImage(0x7000010ULL,&image);
    require(!stale.ok()&&stale.code()==ErrorCode::kNotFound&&stale.message().find("stale")!=std::string::npos&&stale.message().find("generation")!=std::string::npos,"superseded runtime address reports staleness with its generation");
    require(client.runtimeToImage(0x9000010ULL,&image).ok()&&image==0x1010,"current runtime address still resolves");
    require(client.selectThread(2,2).ok(),"identical TID in a different process is a process switch");
    const auto switched=client.snapshot().targetGeneration;
    require(switched>generation&&client.snapshot().processId==2,"process switch advances the generation even with an equal thread ID");
    require(client.snapshot().activeMappings==0&&client.snapshot().imageId.empty()&&client.addressMappingState(0x1010)==DebuggerAddressMappingState::kStale,"process switch drops the mapping and leaves the address stale");
    require(client.snapshot().registerLayoutEntries==0,"a process switch drops the exact register layout");
    require(client.readRegisters(&registers).ok()&&registers.size()==1&&registers[0].name.find("raw-register")!=std::string::npos,"process switch falls back to the raw register file");
    const auto moved=client.imageToRuntime(0x1010,&runtime);
    require(!moved.ok()&&moved.code()==ErrorCode::kNotFound&&moved.message().find("process 0x1")!=std::string::npos,"stale image address names the process it was mapped for");
    require(client.addressMappingState(0x50000000ULL)==DebuggerAddressMappingState::kUnmapped&&client.imageToRuntime(0x50000000ULL,&runtime).code()==ErrorCode::kUnsupported,"a never-mapped address is unmapped, not stale");
    require(client.selectThread(2,1).ok(),"switch back to the first process");
    require(client.snapshot().targetGeneration>switched,"switching back is another process change");
    require(client.snapshot().activeMappings==0,"switching back does not resurrect the pre-switch mapping");
    require(!client.imageToRuntime(0x1010,&runtime).ok()&&debuggerSnapshotText(client.snapshot()).find("address mappings: 0 active, 2 stale")!=std::string::npos,"snapshot text states mapping and staleness counters");
}
void execIdentity(){
    auto trace=std::make_shared<Trace>();trace->incoming=handshake("")+"+"+packet("OK")+"+"+packet("12345678")+"+"+packet("W00");
    DebuggerOptions options;options.registerLayout={{"pc",0,32}};DebuggerClient client;
    require(client.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote,options).ok(),"single process exec connect");
    std::vector<DebuggerRegister> registers;
    require(client.readRegisters(&registers).ok()&&registers[0].name=="pc"&&client.snapshot().registerLayoutEntries==1,"layout present before exec");
    require(client.setImageMappings({{0x1000,0x7000000ULL,0x100,"fixture"}},"image-digest").ok(),"mapping present before exec");
    const auto generation=client.snapshot().targetGeneration;
    require(client.resume().ok()&&client.waitForStop().ok()&&client.snapshot().state==DebuggerState::kExited,"target exits");
    require(client.snapshot().targetGeneration>generation&&client.snapshot().activeMappings==0&&client.snapshot().staleMappings==1,"exit/exec drops the mapping into the stale archive");
    require(client.snapshot().registerLayoutEntries==0&&!client.snapshot().identityEstablished,"exec drops the register layout and the identity");
    require(!client.readRegisters(&registers).ok()&&client.addressMappingState(0x1010)==DebuggerAddressMappingState::kStale,"no operation reuses the pre-exec mapping");
    Address runtime=0;require(!client.imageToRuntime(0x1010,&runtime).ok(),"pre-exec image address is stale");
    client.disconnect();
    const auto disconnected=client.snapshot().targetGeneration;
    require(client.snapshot().state==DebuggerState::kDisconnected&&client.snapshot().staleMappings==1&&disconnected>generation,"disconnect keeps the stale archive");
    auto restart=std::make_shared<Trace>();restart->incoming=handshake("")+"+"+packet("OK")+"+"+packet("aabbccdd");
    require(client.connect(std::make_unique<Wire>(restart),DebuggerBackend::kGdbRemote).ok(),"reconnect without an explicit layout");
    require(client.snapshot().targetGeneration>disconnected&&client.snapshot().activeMappings==0&&client.snapshot().staleMappings==1,"reconnect advances the generation without resurrecting mappings");
    const auto again=client.imageToRuntime(0x1010,&runtime);
    require(!again.ok()&&again.code()==ErrorCode::kNotFound&&again.message().find("stale")!=std::string::npos,"pre-disconnect image address stays stale after reconnect");
    require(client.addressMappingState(0x1010)==DebuggerAddressMappingState::kStale,"mapping state stays stale, never active, across reconnect");
    require(client.readRegisters(&registers).ok()&&registers.size()==1&&registers[0].name.find("raw-register")!=std::string::npos,"reconnect does not restore the dropped register layout");
    require(client.setImageMappings({{0x1000,0x9000000ULL,0x100,"fixture"}},"image-digest").ok(),"explicit re-map after reconnect");
    require(client.imageToRuntime(0x1010,&runtime).ok()&&runtime==0x9000010ULL,"re-mapped address uses the new ASLR base");
}
void reconnectIdentity(){
    auto trace=std::make_shared<Trace>();trace->incoming=handshake("");
    DebuggerClient client;require(client.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote).ok(),"mapping reconnect connect");
    require(client.setImageMappings({{0x1000,0x2000,0x100,"a"}},{}).ok(),"mapping without an image identity");
    Address runtime=0;require(client.imageToRuntime(0x1010,&runtime).ok(),"identity-less mapping still resolves while current");
    client.disconnect();
    require(client.snapshot().activeMappings==0&&client.snapshot().staleMappings==1&&client.addressMappingState(0x1010)==DebuggerAddressMappingState::kStale,"disconnect stales the mapping immediately");
    auto legacy=std::make_shared<Trace>();legacy->incoming=handshake("");
    require(client.connect(std::make_unique<Wire>(legacy),DebuggerBackend::kGdbRemote).ok(),"reconnect after disconnect");
    require(client.addressMappingState(0x1010)==DebuggerAddressMappingState::kStale&&client.imageToRuntime(0x1010,&runtime).code()==ErrorCode::kNotFound,"reconnect does not resurrect the pre-disconnect mapping");
    require(client.setImageMappings({}).ok()&&client.addressMappingState(0x1010)==DebuggerAddressMappingState::kStale,"clearing mappings keeps the stale record");
}
void targetDescriptions(){
    using Documents=std::map<std::string,std::string>;
    auto parse=[](const Documents& documents,std::vector<DebuggerRegisterSpec>* out,std::vector<std::string>* requested=nullptr){
        return readRspTargetDescription([&](const std::string& annex,std::string* xml){
            if(requested)requested->push_back(annex);const auto found=documents.find(annex);
            if(found==documents.end())return Status::error(ErrorCode::kNotFound,"fixture annex absent");
            *xml=found->second;return Status::success();
        },out);
    };
    std::vector<DebuggerRegisterSpec> layout;std::vector<std::string> requested;
    const Documents documents={
        {"target.xml","<?xml version='1.0' encoding='UTF-8'?><!DOCTYPE target SYSTEM 'gdb-target.dtd'><target version='1.0' xmlns:xi='http://www.w3.org/2001/XInclude'><!-- <reg name='fake' bitsize='4096'/> <xi:include href='missing.xml'/> --><architecture>i386:x86-64</architecture><xi:include href='core.xml'/><feature name='extra'><flags id='flags' size='4'><field name='mode' start='0' end='1'/></flags><reg name='status' bitsize='32' regnum='2'/></feature></target><!-- tail -->"},
        {"core.xml","<feature name='core'><reg name='pc' bitsize='64' regnum='1'/><reg name='r0' bitsize='32' regnum='0'/></feature>"}};
    require(parse(documents,&layout,&requested).ok()&&layout.size()==3,"structural target XML includes features and ignores commented definitions");
    require(requested==std::vector<std::string>({"target.xml","core.xml"}),"only real XML include nodes are fetched");
    require(layout[0].name=="r0"&&layout[1].name=="pc"&&layout[2].name=="status"&&layout[2].number==2,"g layout sorted by register number across included features");
    // The preceding declaration determines an omitted number before sorting.
    const Documents defaults={{"target.xml","<target><feature><reg name='one' bitsize='32' regnum='1'/><reg name='zero' bitsize='32' regnum='0'/><reg name='two' bitsize='32' regnum='2'/><reg name='three' bitsize='32'/></feature></target>"}};
    require(parse(defaults,&layout).ok()&&layout.size()==4&&layout[3].number==3,"default numbers follow document declaration order before packet sorting");
    std::vector<DebuggerRegisterSpec> included;
    require(parse({{"target.xml","<target><feature><xi:include href='pc.xml'/></feature></target>"},{"pc.xml","<reg name='pc' bitsize='32'/>"}},&included).ok()&&included.size()==1&&included[0].name=="pc","include may replace an individual register element");
    require(parse({{"target.xml","<?xml version='1.0'?><!-- copyright --><!DOCTYPE target SYSTEM 'gdb-target.dtd'><!-- features --><target><feature><reg name='pc' bitsize='32'/></feature></target>"}},&included).ok(),"inert external DTD hints may be preceded by XML comments");
    const auto valid=layout;
    for(const auto& xml:{
        std::string("<target><!-- <reg name='pc' bitsize='32'/> --></target>"),
        std::string("<target><feature><![CDATA[<reg name='pc' bitsize='32'/>]]></feature></target>"),
        std::string("<not-target><feature><reg name='pc' bitsize='32'/></feature></not-target>"),
        std::string("<target><reg name='pc' bitsize='32'/></target>"),
        std::string("<target><feature><struct id='x'><reg name='pc' bitsize='32'/></struct></feature></target>"),
        std::string("<target><feature><reg name='pc' bitsize='32'/></wrong></target>"),
        std::string("<target><feature><reg name='pc' bitsize='32' bitsize='64'/></feature></target>"),
        std::string("<target><feature><reg name='pc' bitsize='32'/></feature></target><target/>"),
        std::string("<target><feature><reg name='pc' bitsize='32'/></feature></target><!-- unterminated"),
        std::string("<target><feature><reg name='pc' bitsize='32'/></feature></target><!-- bad -- comment -->"),
        std::string("<target version='2.0'><feature><reg name='pc' bitsize='32'/></feature></target>"),
        std::string("<?xml version='1.0' encoding='UTF-16'?><target><feature><reg name='pc' bitsize='32'/></feature></target>"),
        std::string("<!DOCTYPE target [<!ENTITY pc 'pc'>]><target><feature><reg name='pc' bitsize='32'/></feature></target>"),
        std::string("<!DOCTYPE feature SYSTEM 'gdb-target.dtd'><target><feature><reg name='pc' bitsize='32'/></feature></target>"),
        std::string("<!DOCTYPE target SYSTEM><target><feature><reg name='pc' bitsize='32'/></feature></target>"),
        std::string("<target><feature><reg name='\xff' bitsize='32'/></feature></target>"),
        std::string("<target><feature><reg name='\xed\xa0\x80' bitsize='32'/></feature></target>"),
        std::string("<target><feature><reg name='pc' bitsize='32'/></feature></target>\xef\xbf\xbe"),
        std::string("<target><xi:include href='../core.xml'/></target>"),
        std::string("<target><xi:include href='http://example/core.xml'/></target>"),
        std::string("<target><xi:include href='target.xml'/></target>"),
        std::string("<target><feature><reg name='pc' bitsize='32' regnum='1'/></feature></target>")}){
        const auto status=parse({{"target.xml",xml}},&layout);
        require(!status.ok()&&layout.size()==valid.size()&&layout[0].name==valid[0].name&&layout.back().number==valid.back().number,"hostile/inexact XML never publishes a partial register layout");
    }
    std::string deep="<target><feature>";for(unsigned n=0;n<40;++n)deep+="<struct>";deep+="<reg name='pc' bitsize='32'/>";
    require(!parse({{"target.xml",deep}},&layout).ok(),"XML nesting bounded");
    require(!parse({{"target.xml",std::string(65537,' ')}},&layout).ok(),"target description total byte budget");
    require(!parse({{"target.xml","<target><xi:include href='missing.xml'/></target>"}},&layout).ok(),"fetch failure preserves old layout");
    const std::string good="<target><!-- <reg name='fake' bitsize='4096'/> --><feature><reg name='pc' bitsize='32' regnum='1'/><reg name='r0' bitsize='32' regnum='0'/></feature></target>";
    for(size_t fragment:{1u,7u,4096u}){
        auto trace=std::make_shared<Trace>();trace->fragment=fragment;trace->incoming=handshake("");
        for(size_t at=0;at<good.size();at+=53){const auto part=good.substr(at,53);trace->incoming+="+"+packet(std::string(at+part.size()==good.size()?"l":"m")+part);}
        trace->incoming+="+"+packet("OK")+"+"+packet("aaaaaaaa78563412");DebuggerClient client;
        require(client.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote).ok()&&client.discoverRegisterLayout().ok(),"fragmented target XML discovery");
        Address pc=0;require(client.programCounter(&pc).ok()&&pc==0x12345678,"discovered exact register-number order determines PC");
        require(trace->outgoing.find("qXfer:features:read:target.xml:35,400")!=std::string::npos,"target XML pages use actual byte offsets");
    }
    auto trace=std::make_shared<Trace>();trace->incoming=handshake("")+"+"+packet("l<target><feature><reg name='pc' bitsize='32'/></wrong></target>");DebuggerClient broken;
    require(broken.connect(std::make_unique<Wire>(trace),DebuggerBackend::kGdbRemote).ok()&&!broken.discoverRegisterLayout().ok()&&trace->closed,"malformed target XML closes the stream without accepting a guessed layout");
    for(const auto& page:{std::string("m"),std::string("l")+std::string(1025,' ')}){
        auto hostile=std::make_shared<Trace>();hostile->incoming=handshake("")+"+"+packet(page);DebuggerClient bounded;
        require(bounded.connect(std::make_unique<Wire>(hostile),DebuggerBackend::kGdbRemote).ok()&&!bounded.discoverRegisterLayout().ok()&&hostile->closed,"zero-progress/over-request target XML pages close the stream");
    }
    auto sorted=std::make_shared<Trace>();sorted->incoming=handshake("")+"+"+packet("OK")+"+"+packet("aaaaaaaa78563412");DebuggerOptions options;options.registerLayout={{"pc",1,32},{"r0",0,32}};DebuggerClient exact;
    require(exact.connect(std::make_unique<Wire>(sorted),DebuggerBackend::kGdbRemote,options).ok(),"unordered explicit register metadata connect");Address pc=0;
    require(exact.programCounter(&pc).ok()&&pc==0x12345678,"explicit layouts also use increasing register-number order");
}
}
int main(){parser();transport();endian();multiprocessThreads();targetDescriptions();processSwitchIdentity();execIdentity();reconnectIdentity();std::cout<<checks<<" debugger portability checks passed\n";}
