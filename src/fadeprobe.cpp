#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#define ImTextureID ImU64
#include <imgui.h>
#include <reshade.hpp>
#include <d3dcompiler.h>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <string>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <algorithm>
extern "C" __declspec(dllexport) const char* NAME="Odyssey Fade Probe";
extern "C" __declspec(dllexport) const char* DESCRIPTION="Experimental read-only pixel shader comparison";
using namespace reshade::api;
static std::mutex mx;
struct Shader {std::vector<unsigned char> bytes;uint64_t count[2]{};};
static std::unordered_map<uint64_t,Shader> shaders;
static std::unordered_map<uint64_t,uint64_t> pipelines;
static std::unordered_map<command_list*,uint64_t> bound;
static int phase=-1;
static ULONGLONG deadline=0;
static size_t byte_total=0;
static unsigned skipped=0;
static char status[160]="Load a scene, then capture baseline and fading.";
static uint64_t hash(const void* data,size_t n){uint64_t h=14695981039346656037ull;auto p=(const unsigned char*)data;for(size_t i=0;i<n;++i){h^=p[i];h*=1099511628211ull;}return h;}
static void init_pipeline(device* dev,pipeline_layout,uint32_t n,const pipeline_subobject* subs,pipeline p){
    if(dev->get_api()!=device_api::d3d11)return;
    for(uint32_t i=0;i<n;++i){
        if(subs[i].type!=pipeline_subobject_type::pixel_shader||!subs[i].data||!subs[i].count)continue;
        auto& d=*static_cast<const shader_desc*>(subs[i].data);
        if(!d.code||d.code_size<4||d.code_size>1024*1024||memcmp(d.code,"DXBC",4))continue;
        uint64_t h=hash(d.code,d.code_size);
        std::lock_guard lock(mx);
        if(!shaders.contains(h)){
            if(shaders.size()>=20000||byte_total+d.code_size>128ull*1024*1024){++skipped;continue;}
            auto b=static_cast<const unsigned char*>(d.code);
            shaders[h].bytes.assign(b,b+d.code_size);byte_total+=d.code_size;
        }
        pipelines[p.handle]=h;
    }
}
static void destroy_pipeline(device*,pipeline p){std::lock_guard lock(mx);pipelines.erase(p.handle);}
static void bind_pipeline(command_list* cmd,pipeline_stage stages,pipeline p){
    if((uint32_t(stages)&uint32_t(pipeline_stage::pixel_shader))==0)return;
    std::lock_guard lock(mx);
    auto it=pipelines.find(p.handle);if(it==pipelines.end())bound.erase(cmd);else bound[cmd]=it->second;
}
static void destroy_cmd(command_list* cmd){std::lock_guard lock(mx);bound.erase(cmd);}
static void reset_cmd(command_list* cmd){std::lock_guard lock(mx);bound.erase(cmd);}
static void count_draw(command_list* cmd){
    std::lock_guard lock(mx);
    if(phase<0||GetTickCount64()>=deadline)return;
    auto it=bound.find(cmd);if(it==bound.end())return;
    auto s=shaders.find(it->second);if(s!=shaders.end())++s->second.count[phase];
}
static bool draw(command_list* cmd,uint32_t,uint32_t,uint32_t,uint32_t){count_draw(cmd);return false;}
static bool draw_indexed(command_list* cmd,uint32_t,uint32_t,uint32_t,int32_t,uint32_t){count_draw(cmd);return false;}
static void start(int p){
    for(auto& [h,s]:shaders)s.count[p]=0;
    phase=p;deadline=GetTickCount64()+8000;
    strcpy_s(status,p?"Capturing fading for 8 seconds":"Capturing baseline for 8 seconds");
}
static void export_capture(){
    wchar_t path[MAX_PATH]{};auto n=GetModuleFileNameW(nullptr,path,MAX_PATH);
    if(!n||n>=MAX_PATH)return;auto slash=wcsrchr(path,L'\\');if(!slash)return;slash[1]=0;
    if(wcslen(path)+80>=MAX_PATH)return;
    wcscat_s(path,L"OdysseyFadeCapture");CreateDirectoryW(path,nullptr);
    wchar_t file[MAX_PATH]{};swprintf_s(file,L"%ls\\comparison.csv",path);
    FILE* csv=nullptr;if(_wfopen_s(&csv,file,L"w")||!csv){strcpy_s(status,"CSV open failed");return;}
    fprintf(csv,"hash,bytes,baseline_draws,fading_draws,discard_candidate\n");
    unsigned exported=0,fail=0;
    for(auto& [h,s]:shaders){
        if(!s.count[0]&&!s.count[1])continue;
        ID3DBlob* asm_blob=nullptr;
        auto hr=D3DDisassemble(s.bytes.data(),s.bytes.size(),0,nullptr,&asm_blob);
        bool discard=false;
        if(SUCCEEDED(hr)&&asm_blob){
            std::string a((const char*)asm_blob->GetBufferPointer(),asm_blob->GetBufferSize());
            discard=a.find("discard_")!=std::string::npos;
        }
        fprintf(csv,"%016llX,%zu,%llu,%llu,%d\n",(unsigned long long)h,s.bytes.size(),(unsigned long long)s.count[0],(unsigned long long)s.count[1],int(discard));
        if(discard){
            swprintf_s(file,L"%ls\\ps_%016llX.asm",path,(unsigned long long)h);
            FILE* f=nullptr;if(!_wfopen_s(&f,file,L"wb")&&f){fwrite(asm_blob->GetBufferPointer(),1,asm_blob->GetBufferSize(),f);fclose(f);}else ++fail;
            swprintf_s(file,L"%ls\\ps_%016llX.cso",path,(unsigned long long)h);
            if(!_wfopen_s(&f,file,L"wb")&&f){fwrite(s.bytes.data(),1,s.bytes.size(),f);fclose(f);++exported;}else ++fail;
        }
        if(asm_blob)asm_blob->Release();
    }
    fclose(csv);sprintf_s(status,"Exported %u discard candidates; %u file failures",exported,fail);
}
static void overlay(effect_runtime*){
    std::lock_guard lock(mx);
    if(phase>=0&&GetTickCount64()>=deadline){phase=-1;strcpy_s(status,"Capture complete");}
    ImGui::TextUnformatted("Read-only experimental fading probe");
    ImGui::Text("Pixel shaders cached: %zu | skipped: %u",shaders.size(),skipped);
    ImGui::TextWrapped("%s",status);
    if(phase<0){
        if(ImGui::Button("Capture baseline (8 seconds)"))start(0);
        if(ImGui::Button("Capture fading (8 seconds)"))start(1);
        if(ImGui::Button("Export comparison"))export_capture();
    }else if(ImGui::Button("Stop capture"))phase=-1;
    ImGui::TextDisabled("No shader replacements. Draw counts are recorded at submission, not pixel coverage.");
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){
        wchar_t path[MAX_PATH]{};GetModuleFileNameW(nullptr,path,MAX_PATH);
        auto name=wcsrchr(path,L'\\');if(!name||_wcsicmp(name+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE;
        reshade::register_event<reshade::addon_event::init_pipeline>(init_pipeline);
        reshade::register_event<reshade::addon_event::destroy_pipeline>(destroy_pipeline);
        reshade::register_event<reshade::addon_event::bind_pipeline>(bind_pipeline);
        reshade::register_event<reshade::addon_event::destroy_command_list>(destroy_cmd);
        reshade::register_event<reshade::addon_event::reset_command_list>(reset_cmd);
        reshade::register_event<reshade::addon_event::draw>(draw);
        reshade::register_event<reshade::addon_event::draw_indexed>(draw_indexed);
        reshade::register_overlay("Odyssey Fade Probe",overlay);
    }else if(reason==DLL_PROCESS_DETACH&&!reserved)reshade::unregister_addon(self);
    return TRUE;
}
