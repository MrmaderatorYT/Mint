#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <cstring>
#include <string>
#include <vector>

#include "mint/analysis/exception_metadata.h"
#include "mint/analysis/cxx_metadata.h"
#include "mint/analysis/code_analyzer.h"
#include "mint/decompile/decompiler.h"
#include "mint/ir/lifter.h"
#include "mint/base/mapped_file.h"
#include "mint/session.h"
#include "program_fresh_oracle.h"

using namespace mint;
namespace {
size_t checks=0,filesWithPlainCalls=0;
void require(bool good,const char* message) { ++checks;if(!good){std::fprintf(stderr,"exception metadata: %s\n",message);std::exit(1);} }
void success(const Status& status,const char* message){if(!status.ok())std::fprintf(stderr,"%s\n",status.toString().c_str());require(status.ok(),message);}
void integer(std::vector<u8>* bytes,u64 value,size_t width){for(size_t i=0;i<width;++i)bytes->push_back(static_cast<u8>(value>>(i*8)));}
void set(std::vector<u8>* bytes,size_t at,u64 value,size_t width){require(at+width<=bytes->size(),"fixture integer bounds");for(size_t i=0;i<width;++i)(*bytes)[at+i]=static_cast<u8>(value>>(i*8));}
std::vector<u8> frames(size_t width,bool extended=false,unsigned version=1){
    std::vector<u8> bytes;
    auto begin=[&](){const size_t at=bytes.size();if(extended){integer(&bytes,0xffffffffu,4);integer(&bytes,0,8);}else integer(&bytes,0,4);return at;};
    auto end=[&](size_t at){const size_t header=extended?12:4;set(&bytes,at+(extended?4:0),bytes.size()-at-header,extended?8:4);};
    const size_t cie=begin();integer(&bytes,0,4);bytes.push_back(static_cast<u8>(version));
    bytes.insert(bytes.end(),{'z','L','R',0});if(version==4){bytes.push_back(static_cast<u8>(width));bytes.push_back(0);}
    bytes.insert(bytes.end(),{1,0x78,16,2,0,0x1b});end(cie);
    const size_t fde=begin(),link=bytes.size();integer(&bytes,link-cie,4);
    const Address pcField=0x3000+bytes.size();integer(&bytes,0x1000-pcField,4);integer(&bytes,0x20,4);
    bytes.push_back(static_cast<u8>(width));integer(&bytes,0x5000,width);end(fde);integer(&bytes,0,4);return bytes;
}
std::vector<u8> lsda(size_t width,u8 typeEncoding=0,Address type=0){
    std::vector<u8> bytes{0xff,typeEncoding,0,1,12,
        0,4,16,1, 4,4,20,3, 8,4,0,0, // Ordered ranges, two landing pads and no handler.
        0,0,1,0}; // Cleanup and catch(index1).
    const size_t typeAt=bytes.size();
    if(typeEncoding==0x9b)integer(&bytes,0x7000-(0x5000+typeAt),4);
    else integer(&bytes,type,width);
    bytes[2]=static_cast<u8>(bytes.size()-3);return bytes;
}
struct Fixture {
    size_t width;
    std::vector<u8> code=std::vector<u8>(64,0xc3),eh,exceptions,type=std::vector<u8>(32,0),slot=std::vector<u8>(8,0);
    MemoryMap memory;
    explicit Fixture(size_t pointerWidth,u8 typeEncoding=0,Address typeAddress=0,bool extended=false,unsigned version=1)
        :width(pointerWidth),eh(frames(pointerWidth,extended,version)),exceptions(lsda(pointerWidth,typeEncoding,typeAddress)) {
        memory.addSegment(0x1000,code.size(),{code.data(),code.size()},kMemRead|kMemExec,"code");
        memory.addSegment(0x3000,eh.size(),{eh.data(),eh.size()},kMemRead,".eh_frame");
        memory.addSegment(0x5000,exceptions.size(),{exceptions.data(),exceptions.size()},kMemRead,".gcc_except_table");
        memory.addSegment(0x6000,type.size(),{type.data(),type.size()},kMemRead,"typeinfo");
        memory.addSegment(0x7000,slot.size(),{slot.data(),slot.size()},kMemRead,"unresolved GOT");memory.finalize();
    }
    UnwindFrame frame(){std::vector<UnwindFrame> result;success(parseEhFrameSection({eh.data(),eh.size()},0x3000,memory,width,10,&result),"decode CIE/FDE");require(result.size()==1,"one validated FDE");return result[0];}
};
void synthetic(size_t width,bool extended,unsigned version){
    Fixture f(width,0,0,extended,version);const auto frame=f.frame();
    require(frame.entry==0x1000 && frame.end==0x1020 && frame.cie==0x3000 && frame.lsda==0x5000,"validated entry/extent/LSDA provenance");
    ExceptionFunction result;success(parseExceptionLsda({f.exceptions.data(),f.exceptions.size()},0x5000,f.memory,width,frame,10,&result),"parse cleanup/catch callsites");
    require(result.callSites.size()==3 && result.callSites[0].start==0x1000 && result.callSites[0].end==0x1004 && result.callSites[0].landingPad==0x1010,"callsite offset and landing pad mapping");
    require(result.callSites[0].actions.size()==1 && result.callSites[0].actions[0].filter==0,"cleanup action");
    require(result.callSites[1].actions[0].filter==1 && result.callSites[1].actions[0].catchAll && result.callSites[1].actions[0].typeResolved,"encoded null is catch all");
    require(result.callSites[2].landingPad==kNoAddress && result.callSites[2].actions.empty(),"missing landing pad explicit");
    require(result.landingPads.size()==2 && result.landingPads[0].regions.size()==1 && result.landingPads[0].regions[0].cleanup &&
        result.landingPads[1].regions[0].catchAll && result.callSites[result.landingPads[1].regions[0].callSiteIndex].actions.size()==1,"protected regions grouped by verified landing pad with ordered cleanup/catch dispatch");
    for(size_t size=0;size<f.exceptions.size();++size){result.callSites.push_back({});require(!parseExceptionLsda({f.exceptions.data(),size},0x5000,f.memory,width,frame,10,&result).ok() && result.callSites.empty(),"LSDA truncation fails transactionally");}
    std::vector<UnwindFrame> decoded;
    for(size_t size=0;size<f.eh.size();++size){const auto status=parseEhFrameSection({f.eh.data(),size},0x3000,f.memory,width,10,&decoded);require(status.ok()?decoded.size()<=1:decoded.empty(),"framing truncation never fabricates records");}
    auto corrupt=f.eh;set(&corrupt,0,0xfffffff0u,4);require(!parseEhFrameSection({corrupt.data(),corrupt.size()},0x3000,f.memory,width,10,&decoded).ok() && decoded.empty(),"reserved record size rejected");
    corrupt=f.eh;const size_t cieLength=extended?12+4+1+4+(version==4?2:0)+6:4+4+1+4+(version==4?2:0)+6;
    set(&corrupt,cieLength+(extended?12:4),0xffffffffu,4);std::vector<std::string> notes;
    success(parseEhFrameSection({corrupt.data(),corrupt.size()},0x3000,f.memory,width,10,&decoded,&notes),"invalid backward CIE link excluded");require(decoded.empty()&&!notes.empty(),"invalid FDE has explicit note");
    require(!parseEhFrameSection({f.eh.data(),f.eh.size()},0x3000,f.memory,width,0,&decoded).ok(),"FDE count bounded");
    require(!parseExceptionLsda({f.exceptions.data(),f.exceptions.size()},0x5000,f.memory,width,frame,2,&result).ok(),"callsite count bounded");
    auto bad=f.exceptions;bad[5]=31;require(!parseExceptionLsda({bad.data(),bad.size()},0x5000,f.memory,width,frame,10,&result).ok(),"unsorted/out-of-range callsite rejected");
    bad=f.exceptions;bad[7]=127;require(!parseExceptionLsda({bad.data(),bad.size()},0x5000,f.memory,width,frame,10,&result).ok(),"unmapped landing pad rejected");
    bad=f.exceptions;bad[8]=127;require(!parseExceptionLsda({bad.data(),bad.size()},0x5000,f.memory,width,frame,10,&result).ok(),"action index outside table rejected");
    bad=f.exceptions;bad[18]=0x7f;require(!parseExceptionLsda({bad.data(),bad.size()},0x5000,f.memory,width,frame,10,&result).ok(),"cyclic action chain rejected");
    bad=f.exceptions;bad[3]=0x31;require(!parseExceptionLsda({bad.data(),bad.size()},0x5000,f.memory,width,frame,10,&result).ok(),"unknown data-relative callsite base rejected");
}
void types(){
    Fixture direct(8,0,0x6000);ExceptionFunction result;
    success(parseExceptionLsda({direct.exceptions.data(),direct.exceptions.size()},0x5000,direct.memory,8,direct.frame(),10,&result),"direct catch type");
    require(result.callSites[1].actions[0].typeInfo==0x6000 && !result.callSites[1].actions[0].catchAll,"mapped catch type is not catch all");
    Fixture indirect(8,0x9b);
    success(parseExceptionLsda({indirect.exceptions.data(),indirect.exceptions.size()},0x5000,indirect.memory,8,indirect.frame(),10,&result),"unresolved relocated type pointer");
    require(!result.callSites[1].actions[0].typeResolved && !result.callSites[1].actions[0].catchAll && result.callSites[1].actions[0].indirectSlot==0x7000,"zero unresolved GOT import never becomes catch all");
    auto chain=direct.exceptions;chain[18]=1; // nextField18 +1 -> catch record19.
    success(parseExceptionLsda({chain.data(),chain.size()},0x5000,direct.memory,8,direct.frame(),10,&result),"relative chained action");
    require(result.callSites[0].actions.size()==2 && result.callSites[0].actions[1].filter==1,"action displacement base is next field, not end of field");
    auto negative=direct.exceptions;negative[19]=0x7f;
    success(parseExceptionLsda({negative.data(),negative.size()},0x5000,direct.memory,8,direct.frame(),10,&result),"negative legacy filter inventory");require(!result.notes.empty(),"unsupported exception specification explicitly noted");
}
std::vector<u8> fsize(const std::vector<u8>& bytes){
    std::vector<u8> copy(bytes.begin(),bytes.end()-4);return copy;
}
void supportBoundary(){
    // A frame with no LSDA pointer claims nothing: that is the `noexcept`/C case
    // and it must stay `kAbsent`, not an empty claimed edge.
    Fixture f(8,0,0x6000);const auto frame=f.frame();
    require(frame.lsda==0x5000,"fixture frame carries an LSDA pointer");
    std::vector<UnwindFrame> absentFrame{frame};absentFrame[0].lsda=0;
    std::vector<std::string> notes;
    auto absent=inspectExceptionEvidenceFrom({f.exceptions.data(),f.exceptions.size()},0x5000,
        f.memory,8,absentFrame,10,&notes);
    require(absent.size()==1 && absent[0x1000].support==ExceptionSupport::kAbsent &&
        absent[0x1000].regions.empty() && absent[0x1000].diagnostic.empty(),
        "no LSDA pointer is kAbsent with no region and no diagnostic");

    // A decoded LSDA reports regions and never claims support is absent.
    auto decoded=inspectExceptionEvidenceFrom({f.exceptions.data(),f.exceptions.size()},0x5000,
        f.memory,8,{frame},10,&notes);
    require(decoded[0x1000].support==ExceptionSupport::kDecoded && !decoded[0x1000].regions.empty() &&
        decoded[0x1000].landingPadKnown(),"decoded LSDA keeps regions and known pads");
    require(decoded[0x1000].regions.size()==2 && decoded[0x1000].regions[0].actions.cleanup &&
        decoded[0x1000].regions[1].actions.catchType && !decoded[0x1000].regions[1].actions.catchAll,
        "region keeps the cleanup action and the typed catch apart");
    // A null type record is the catch-all class, kept distinct from a typed catch.
    Fixture catchAll(8,0,0);
    auto all=inspectExceptionEvidenceFrom({catchAll.exceptions.data(),catchAll.exceptions.size()},
        0x5000,catchAll.memory,8,{catchAll.frame()},10,&notes);
    // A positive filter is always a typed catch slot; a null record makes it the
    // catch-all class as well, so the two facts stay independent.
    require(all[0x1000].regions.size()==2 && all[0x1000].regions[1].actions.catchAll &&
        all[0x1000].regions[1].actions.catchType,"null catch type is the catch-all class");

    // A present but unreadable LSDA keeps the low-level edge with a diagnostic
    // instead of vanishing: truncating the record is the cheapest real case.
    auto truncated=fsize(f.exceptions);notes.clear();
    auto unreadable=inspectExceptionEvidenceFrom({truncated.data(),truncated.size()},0x5000,
        f.memory,8,{frame},10,&notes);
    require(unreadable[0x1000].support==ExceptionSupport::kUnreadable &&
        !unreadable[0x1000].diagnostic.empty() && unreadable[0x1000].regions.empty(),
        "truncated LSDA is kUnreadable with an explicit diagnostic");
    require(!notes.empty() && notes.front().find("Exception evidence")!=std::string::npos,
        "unreadable LSDA is also reported as a note");

    // An LSDA pointer outside the mapped section is unreadable, not absent.
    auto outsideFrame=std::vector<UnwindFrame>{frame};outsideFrame[0].lsda=0x5ff0;
    auto outside=inspectExceptionEvidenceFrom({f.exceptions.data(),f.exceptions.size()},0x5000,
        f.memory,8,outsideFrame,10,&notes);
    require(outside[0x1000].support==ExceptionSupport::kUnreadable &&
        outside[0x1000].diagnostic.find("does not point into")!=std::string::npos,
        "LSDA outside the section is unreadable with the reason");

    // Frame without an LSDA is never turned into a claimed region by a neighbour.
    std::vector<UnwindFrame> mixed{frame,frame};mixed[1].entry=0x1010;mixed[1].lsda=0;
    auto both=inspectExceptionEvidenceFrom({f.exceptions.data(),f.exceptions.size()},0x5000,
        f.memory,8,mixed,10,&notes);
    require(both[0x1000].support==ExceptionSupport::kDecoded &&
        both[0x1010].support==ExceptionSupport::kAbsent,
        "one decoded frame does not make a neighbour's absence decoded");
}
// One LSDA call site may cover several blocks: `try { if (x) a(); b(); }`. Every
// block with a call inside the range can unwind, not just the first one.
void multiBlockRegion(){
    CodeMap code;std::vector<Address> addresses;
    const auto add=[&](Address address,FlowKind flow,Address target=kNoAddress){
        InsnRecord insn;insn.address=address;insn.size=4;insn.flow=flow;insn.target=target;
        code.insert(insn);addresses.push_back(address);};
    add(0x1000,FlowKind::kCondJump,0x100c);           // block 0, before the range
    add(0x1004,FlowKind::kCall,0x9000);               // block 1, protected call
    add(0x1008,FlowKind::kJump,0x1010);
    add(0x100c,FlowKind::kNormal);                // block 2, protected, cannot throw
    add(0x1010,FlowKind::kIndirectCall);              // block 3, protected call
    add(0x1014,FlowKind::kJump,0x101c);
    add(0x1018,FlowKind::kReturn);
    add(0x101c,FlowKind::kCall,0x9000);               // outside the range
    add(0x1020,FlowKind::kReturn);
    add(0x1024,FlowKind::kReturn);                    // landing pad
    code.finalize();
    ExceptionRegion region;region.start=0x1004;region.end=0x1014;region.landingPad=0x1024;region.actions.cleanup=true;
    const auto cfg=ControlFlowGraph::build(code,addresses,0x1000,{},{region});
    const u32 pad=cfg.blockAt(0x1024);
    const auto unwinds=[&](Address address){
        const auto& edges=cfg.blocks()[cfg.blockAt(address)].exceptionSuccessors;
        return edges.size()==1&&edges[0].target==pad&&edges[0].actions.cleanup;};
    require(cfg.blocks()[pad].landingPad,"multi-block region keeps its landing pad");
    require(unwinds(0x1004),"first protected call unwinds to the pad");
    require(unwinds(0x1010),"a protected call in a later block unwinds to the pad too");
    require(cfg.blocks()[cfg.blockAt(0x1000)].exceptionSuccessors.empty()&&
        cfg.blocks()[cfg.blockAt(0x100c)].exceptionSuccessors.empty()&&
        cfg.blocks()[cfg.blockAt(0x101c)].exceptionSuccessors.empty(),
        "blocks without a protected call gain no exception edge");
    require(cfg.exceptionEdgeCount()==2&&cfg.blocks()[pad].exceptionPredecessors.size()==2&&
        cfg.unresolvedExceptionEdges()==0,"both ends of every exception edge agree");
}
// A jump table that only a landing pad reaches is part of the function, and the saved analysis restores it.
void switchInHandler(const char* path){
    const auto project=(std::filesystem::temp_directory_path()/("mint-handler-"+std::to_string(getpid())+".mint")).string();
    const auto drop=[&]{std::error_code error;std::filesystem::remove(project,error);std::filesystem::remove(project+".analysis",error);};
    drop();size_t cases[2]={};
    for(int pass=0;pass<2;++pass){
        Session session;success(session.openPath(path),"open the handler fixture");success(session.attachProject(project),"attach the handler Program");
        success(session.analyze(),"analyze the handler fixture");
        for(const auto& function:session.analyzer().functions()){
            size_t inHandler=0,indirect=0;
            for(Address address:function.instructions){const auto* record=session.analyzer().code().find(address);indirect+=record&&record->flow==FlowKind::kIndirectJump;}
            require(function.indirectJumps==indirect,"the function counts every indirect jump it owns");
            for(const auto& jump:function.resolvedIndirectJumps)for(const auto& region:function.exceptionRegions)
                if(region.landingPad!=kNoAddress&&jump.branch>=region.landingPad){inHandler=jump.switchCases.size();break;}
            cases[pass]+=inHandler;
        }
        require(testing::hasAnalysisMode(session,pass?"restored":"full"),"the handler Program is analyzed once and then restored");
    }
    drop();require(cases[0]==14&&cases[1]==14,"a switch inside a handler keeps its fourteen cases");
}
void real(const char* path){
    MappedFile file;success(file.open(path),"open real clang C++ fixture");ElfImage image;success(image.load(file.view()),"load linked throw/catch ELF");
    std::vector<std::string> warnings;const auto frames=collectUnwindFrames(image,200000,&warnings);
    require(!frames.empty(),"real linked ELF FDE inventory");bool haveLsda=false;for(const auto& frame:frames)haveLsda|=frame.lsda!=0;require(haveLsda,"real C++ FDE LSDA augmentation");
    const auto roots=collectUnwindRoots(image,200000,&warnings);require(!roots.empty(),"headerless function roots consumed");
    const auto report=inspectExceptionMetadata(image,1024);require(!report.functions.empty(),"real clang LSDA decoded");
    size_t landing=0,cleanup=0,catchType=0,catchAll=0;
    for(const auto& function:report.functions)for(const auto& row:function.callSites){landing+=row.landingPad!=kNoAddress;for(const auto& action:row.actions){cleanup+=action.filter==0;catchType+=action.filter>0&&!action.catchAll;catchAll+=action.catchAll;}}
    require(landing&&catchType&&catchAll,"real throw/catch/catchall landing pad inventory");
    require(cxxMetadataText(image).find("Exception metadata")!=std::string::npos,"C++ report includes LSDA inventory");
    CodeAnalyzer analyzer;CodeAnalyzer::Options options;options.linearSweepFallback=false;success(analyzer.analyze(image,options),"analyze with FDE roots");
    bool consumed=false;for(const auto& function:analyzer.functions())consumed|=function.origin==FunctionOrigin::kUnwind;require(consumed,"real FDE roots reach analyzer provenance");

    // The edge must survive analysis: a protected call site keeps a landing-pad
    // edge in its own relation, the pad becomes a block of the same body, and the
    // normal successor set of the protecting block is unchanged by it.
    const Function* protector=nullptr;const BasicBlock* protectedBlock=nullptr;const BasicBlock* padBlock=nullptr;
    size_t edges=0,blocks=0,absentBodies=0,throwingCalls=0;
    for(const auto& function:analyzer.functions()){
        if(function.exceptionSupport==ExceptionSupport::kAbsent)++absentBodies;
        for(const auto& block:function.cfg.blocks()){
            edges+=block.exceptionSuccessors.size();
            if(block.exceptionSuccessors.empty())continue;
            protector=&function;protectedBlock=&block;
            const auto& edge=block.exceptionSuccessors.front();
            padBlock=&function.cfg.blocks()[edge.target];
            for(const auto& region:function.exceptionRegions)
                if(region.start>=block.start&&region.start<block.end&&region.landingPad==padBlock->start)
                    for(Address address:function.instructions)
                        if(address>=region.start&&address<region.end&&analyzer.code().find(address)&&
                           analyzer.code().find(address)->flow==FlowKind::kCall)++throwingCalls;
        }
        for(const auto& block:function.cfg.blocks())
            if(block.landingPad)++blocks;
    }
    require(protector!=nullptr&&protectedBlock!=nullptr&&padBlock!=nullptr,"a protected block keeps an exception edge to a decoded landing pad");
    require(edges>0&&blocks>0,"exception edges and landing-pad blocks exist");
    require(throwingCalls>0,"the protected range covers a call that can throw");
    // The pad is a leader block of its own starting exactly at the pad address.
    require(padBlock->landingPad&&padBlock->start!=protectedBlock->start&&padBlock->insnCount>0,
        "landing pad is its own block with decoded instructions");
    // Not folded into normal flow: an exception edge never appears in a static
    // successor list, and a pad reached only by the unwinder has no static
    // predecessor either.
    size_t padOnly=0,staticTotal=0,exceptionTotal=0;
    for(const auto& function:analyzer.functions())
        for(const auto& block:function.cfg.blocks()){
            staticTotal+=block.successors.size();
            exceptionTotal+=block.exceptionSuccessors.size();
            for(const auto& edge:block.successors)
                require(std::find_if(block.exceptionSuccessors.begin(),
                                     block.exceptionSuccessors.end(),
                                     [&](const ExceptionCfgEdge& item){return item.target==edge.target;})==
                        block.exceptionSuccessors.end(),
                        "an edge is either static or exceptional, never both");
        }
    require(exceptionTotal>0&&staticTotal>0,"both relations are populated");
    for(const auto& function:analyzer.functions()){
        size_t staticHere=0;
        for(const auto& block:function.cfg.blocks())staticHere+=block.successors.size();
        require(function.cfg.edgeCount()==staticHere,"edgeCount stays the static count");
    }
    for(const auto& function:analyzer.functions())
        for(const auto& block:function.cfg.blocks()){
            if(!block.landingPad)continue;
            bool staticallyReached=false;
            for(const auto& other:function.cfg.blocks())
                for(const auto& edge:other.successors)staticallyReached|=edge.target==block.id;
            if(!staticallyReached&&!block.exceptionPredecessors.empty())++padOnly;
        }
    require(padOnly>0,"a landing pad is reached only by its exception edge");
    require(!protectedBlock->exceptionSuccessors.empty(),"protected block keeps its exception edge");

    // Absent support claims nothing: a body without an LSDA has no exception edge.
    require(absentBodies>0,"fixture has bodies without an LSDA");
    for(const auto& function:analyzer.functions())
        if(function.exceptionSupport==ExceptionSupport::kAbsent&&!function.cfg.empty()){
            size_t functionEdges=0;
            for(const auto& block:function.cfg.blocks())functionEdges+=block.exceptionSuccessors.size();
            require(functionEdges==0,"no-LSDA body gains no exception edge");
            require(function.exceptionRegions.empty(),"no-LSDA body has no region");
        }

    // Negative: a plain sequential call gains no exception edge. A body with no
    // LSDA at all calls and returns without ever producing one.
    size_t plainCalls=0;
    for(const auto& function:analyzer.functions()){
        if(function.exceptionSupport!=ExceptionSupport::kAbsent)continue;
        for(const auto& block:function.cfg.blocks()){
            if(block.insnCount==0)continue;
            const InsnRecord& tail=analyzer.code().instructions()[block.firstInsn+block.insnCount-1];
            if(tail.flow!=FlowKind::kCall&&tail.flow!=FlowKind::kIndirectCall)continue;
            ++plainCalls;
            require(block.exceptionSuccessors.empty(),"an unprotected call gains no exception edge");
        }
    }
    if(plainCalls!=0) ++filesWithPlainCalls;
    else std::printf("%s: no no-LSDA block ends in a call\n",path);

    // The structured text keeps the pad visible and marks both ends.
    Lifter lifter;success(lifter.open(image.arch()),"lifter opens");
    IrFunction ir;const Function& target=*protector;
    success(lifter.liftFunction(target,image.memory(),&ir),"lift the function with an exception edge");
    require(ir.verify().empty(),"IR keeps exception edges structurally valid");
    DecompileResult decompiled;success(decompileIr(ir,&decompiled),"decompile the function with an exception edge");
    require(decompiled.cSource.find("landing pad:")!=std::string::npos,"structured text marks the landing pad");
    require(decompiled.cSource.find("may unwind to block_")!=std::string::npos,"structured text marks the exception edge at the source");
    require(decompiled.cSource.find("try/catch not reconstructed")!=std::string::npos,
        "structured text states that try/catch is not reconstructed");
    require(decompiled.report.status==DecompileStatus::kPartial,"exception support keeps the verdict partial, not complete");
    bool exceptionDiagnostic=false;
    for(const auto& diagnostic:decompiled.report.diagnostics)
        exceptionDiagnostic|=diagnostic.analysis=="exception"&&
            diagnostic.reason.find("landing-pad edge")!=std::string::npos;
    require(exceptionDiagnostic,"report carries the exception-edge diagnostic");
    // The pad block body is emitted and is not merged with the protecting body.
    require(decompiled.cSource.find("block_"+std::to_string(padBlock->id)+":;")!=std::string::npos,
        "landing pad keeps its own labelled block in the output");

    // A body without an LSDA says so in the text instead of looking complete.
    for(const auto& function:analyzer.functions()){
        if(function.exceptionSupport!=ExceptionSupport::kAbsent||function.cfg.empty())continue;
        IrFunction absentIr;
        if(!lifter.liftFunction(function,image.memory(),&absentIr).ok())continue;
        DecompileResult absentText;
        if(!decompileIr(absentIr,&absentText).ok())continue;
        require(absentText.cSource.find("No LSDA for this body")!=std::string::npos,
            "no-LSDA body states that no exception edge is claimed");
        break;
    }

    // Snapshot/restore re-derives the same edges from the image, not from the
    // snapshot, and never invents one for a body that has none.
    size_t protectorEdges=0;
    for(const auto& block:protector->cfg.blocks())protectorEdges+=block.exceptionSuccessors.size();
    const auto saved=analyzer.snapshot();CodeAnalyzer restored;
    success(restored.restore(image,options,saved),"restore with exception edges");
    const Function* restoredProtector=restored.functionAt(protector->entry);
    require(restoredProtector!=nullptr,"restore keeps the protecting function");
    size_t restoredEdges=0;
    for(const auto& block:restoredProtector->cfg.blocks())restoredEdges+=block.exceptionSuccessors.size();
    require(restoredEdges==protectorEdges,"restore reproduces the same exception edge count");
    for(const auto& block:restoredProtector->cfg.blocks())
        for(const auto& edge:block.exceptionSuccessors)
            require(restoredProtector->cfg.blocks()[edge.target].landingPad,
                "restored exception target is still a landing pad");
    // An LSDA that is present but unreadable keeps the boundary: no edge vanishes
    // silently, the body says that dispatch is unproven, and the analysis warns.
    {
        const u8 broken=0x50; // Unsupported landing-pad base encoding.
        require(image.applyPatch(
            [&]() -> Address {
                for(const auto& frame:collectUnwindFrames(image,200000,&warnings))
                    if(frame.entry==protector->entry)return frame.lsda;
                return kNoAddress;
            }(),
            ByteView(&broken,1)).ok(),"patch the protector LSDA encoding");
        CodeAnalyzer brokenAnalyzer;
        success(brokenAnalyzer.analyze(image,options),"analyze with an unreadable LSDA");
        const Function* brokenFunction=brokenAnalyzer.functionAt(protector->entry);
        require(brokenFunction!=nullptr,"unreadable LSDA keeps the function");
        require(brokenFunction->exceptionSupport==ExceptionSupport::kUnreadable,
            "unreadable LSDA is kUnreadable, not absent and not decoded");
        require(brokenFunction->exceptionDiagnostic.find("landing-pad edge kept")!=std::string::npos,
            "unreadable LSDA names the boundary and that the edge is kept");
        require(brokenFunction->exceptionRegions.empty(),"unreadable LSDA invents no region");
        size_t brokenEdges=0;
        for(const auto& block:brokenFunction->cfg.blocks())brokenEdges+=block.exceptionSuccessors.size();
        require(brokenEdges==0,"unreadable LSDA adds no edge, and loses no block");
        bool warned=false;
        for(const auto& warning:brokenAnalyzer.warnings())
            warned|=warning.find("exception edge kept without decoded actions")!=std::string::npos;
        require(warned,"unreadable LSDA is reported as an analysis warning");
        IrFunction brokenIr;success(lifter.liftFunction(*brokenFunction,image.memory(),&brokenIr),
            "lift the body with an unreadable LSDA");
        DecompileResult brokenText;success(decompileIr(brokenIr,&brokenText),
            "decompile the body with an unreadable LSDA");
        require(brokenText.cSource.find("Exception support boundary")!=std::string::npos,
            "structured text carries the support boundary");
        require(brokenText.report.status==DecompileStatus::kPartial,
            "an unreadable LSDA cannot be reported as complete");
        // The body itself is still there: only the dispatch is unproven.
        require(!brokenFunction->instructions.empty() &&
            brokenFunction->instructions.size()<=protector->instructions.size() &&
            std::binary_search(brokenFunction->instructions.begin(),
                               brokenFunction->instructions.end(),protector->entry),
            "unreadable LSDA keeps the decoded body, the undecodable pad aside");
    }

    std::printf("%s: %zu frames, %zu LSDAs, %zu landing pads, %zu cleanup actions, %zu exception edges\n",
                path,frames.size(),report.functions.size(),landing,cleanup,edges);
}
} // namespace
int main(int argc,char** argv){for(size_t width:{size_t(4),size_t(8)})for(bool extended:{false,true})for(unsigned version:{1u,3u,4u})synthetic(width,extended,version);types();supportBoundary();multiBlockRegion();for(int i=1;i<argc;++i){real(argv[i]);switchInHandler(argv[i]);}
    if(argc>1)require(filesWithPlainCalls>0,"at least one fixture has a plain call in a no-LSDA body");std::printf("exception metadata: %zu checks passed\n",checks);return 0;}
