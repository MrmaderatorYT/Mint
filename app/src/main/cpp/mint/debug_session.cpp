#include "mint/session.h"
#include <algorithm>
#include <sstream>

namespace mint {
DataTypeManager Session::importedDebugTypes() const {
    DataTypeManager types(image_.pointerSize());
    std::vector<std::string> pending;
    for (const auto& type : debugInfo_.types) {
        cancellation::tick();
        if (!type.declaration.empty()) pending.push_back(type.declaration);
    }
    std::string library="MINT_TYPES 1 "+std::to_string(image_.pointerSize())+'\n';
    for (const auto& declaration : pending) {
        cancellation::tick();
        library += declaration + '\n';
    }
    if(types.deserialize(library).ok()) {
        // A debug DIE that names a type but whose storage this build cannot
        // represent is still evidence. Keep the name visible with an explicit
        // caveat instead of dropping it as if the metadata never mentioned it.
        for(const auto& type:debugInfo_.types)
            if(type.declaration.empty() && !type.name.empty())
                types.note(type.name, TypeProvenanceRank::kDebugFact, kCaveatUnsupportedEncoding);
        return types;
    }
    const auto passes=pending.size();
    for(size_t pass=0;pass<passes && !pending.empty();++pass) {
        bool progress=false;
        for(auto it=pending.begin();it!=pending.end();) {
            cancellation::checkpoint();
            if(types.define(*it).ok()){it=pending.erase(it);progress=true;}else ++it;
        }
        if(!progress)break;
    }
    for(const auto& type:debugInfo_.types)
        if(type.declaration.empty() && !type.name.empty())
            types.note(type.name, TypeProvenanceRank::kDebugFact, kCaveatUnsupportedEncoding);
    return types;
}
void Session::readOwnDebugInfo() {
    debugInfo_={};
    externalDebugDigest_.clear();
    if(image_.format()==ImageFormat::kElf64 || image_.format()==ImageFormat::kElf32 || image_.format()==ImageFormat::kMachO64) {
        const auto status=readDwarf(image_,&debugInfo_);
        if(!status.ok()){debugInfo_.partial=true;debugInfo_.warnings.push_back(status.toString());}
    }
}
void Session::loadDebugInfo() {
    readOwnDebugInfo();
    sourceRoots_.clear();
    program_=Program(image_.pointerSize());
    // `partial` means this build already failed or truncated part of the
    // metadata: keep the facts, but caveat them so they lose to analysis
    // evidence instead of pretending to be authoritative.
    const auto status=program_.setImportedTypes(importedDebugTypes(), debugInfo_.partial);
    if(!status.ok())debugInfo_.warnings.push_back("Debug types not adopted: "+status.toString());
}
std::string Session::sourceLocationText(Address address) const {
    const auto found=sourceLocations(debugInfo_.sources,address);
    std::string text;
    for(size_t i=0;i<found.size() && i<4;++i)text+=(i?" or ":"")+found[i].text();
    if(found.size()>4)text+=" or "+std::to_string(found.size()-4)+" more";
    return text;
}
std::string Session::sourceNavigationText(Address address) const {
    std::ostringstream text;
    for(const auto& place:sourceLocations(debugInfo_.sources,address)) {
        const auto source=resolveSource(place.file,sourceRoots_);
        const char* state=source.state==SourceResolution::State::kMapped ? "mapped" : source.state==SourceResolution::State::kNoRoot ? "no-folder" : "unsafe-path";
        text<<state<<'\t'<<place.line<<'\t'<<place.column<<'\t'<<place.file<<'\t'<<source.to<<'\t'<<source.relative<<'\n';
    }
    return text.str();
}
std::string Session::sourceLinesText(const std::string& file,u32 line) const {
    std::ostringstream text;
    for(const auto& place:sourceLineRanges(debugInfo_.sources,file,line)) {
        const auto* function=analyzer_.functionContaining(place.start);
        text<<"0x"<<std::hex<<place.start<<"\t0x"<<place.end<<std::dec<<'\t'<<place.text()<<'\t'<<(function ? nameAt(function->entry) : "")<<'\n';
    }
    return text.str();
}
std::string Session::sourceExcerpt(Address address,u32 context) const {
    const auto found=sourceLocations(debugInfo_.sources,address);
    if(found.empty())return "No source line is recorded for this address\n";
    std::ostringstream text;
    if(found.size()>1)text<<"! The debug data gives "<<found.size()<<" source places for this address; none is more certain\n";
    for(size_t i=0;i<found.size() && i<4;++i) {
        const auto& place=found[i];std::string content;
        text<<place.text()<<'\n';
        if(!place.line)continue;
        const auto status=readMappedSource(resolveSource(place.file,sourceRoots_),&content);
        if(!status.ok()){text<<"! "<<status.message()<<'\n';continue;}
        std::istringstream lines(content);std::string line;const u32 first=place.line>context ? place.line-context : 1;bool shown=false;
        for(u32 number=1;number<=u64(place.line)+context && std::getline(lines,line);++number)if(number>=first) {
            shown|=number==place.line;
            text<<(number==place.line ? "> " : "  ")<<number<<'\t'<<line.substr(0,400)<<'\n';
        }
        if(!shown)text<<"! The file ends before line "<<place.line<<"; it may be another version\n";
    }
    for(const auto* call:inlinedCalls(debugInfo_.inlined,address)) {
        text<<"inlined "<<(call->name.empty() ? "function" : call->name);
        if(call->callLine)text<<", called at "<<(call->callFile.empty() ? "unknown file" : call->callFile)<<':'<<call->callLine;
        text<<'\n';
    }
    return text.str();
}
} // namespace mint
