#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#define ImTextureID ImU64
#include <imgui.h>
#include <reshade.hpp>
#include <safetyhook.hpp>
#include <atomic>
#include <mutex>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cmath>
#include <cstdint>
#include <algorithm>
#include <vector>

extern "C" __declspec(dllexport) const char* NAME="Odyssey Camera Control";
extern "C" __declspec(dllexport) const char* DESCRIPTION="v0.3 observational camera publication probe";
static FILE* log_file=nullptr;
static std::mutex log_mutex, sample_mutex;
static safetyhook::MidHook* hook=nullptr;
static std::atomic<bool> capture{false};
static std::atomic<unsigned long long> hits{0},invalid{0};
static uintptr_t candidate=0;
static bool scanned=false;
static char status[160]="Not scanned";
static const unsigned char signature[]={0x66,0x0f,0x7f,0x86,0x90,0,0,0,0x66,0x0f,0x7f,0x0f,0x89,0x86,0xb0,0,0,0};
struct Sample{uintptr_t camera;float xyz[4],q[4],fov;DWORD tid;};
static Sample latest{};
static unsigned long long last_logged=0;
static void log(const char* fmt,...){
    std::lock_guard lock(log_mutex);if(!log_file)return;
    va_list args;va_start(args,fmt);vfprintf(log_file,fmt,args);va_end(args);fputc('\n',log_file);fflush(log_file);
}
static void open_log(HMODULE self){
    wchar_t path[MAX_PATH]{};DWORD n=GetModuleFileNameW(self,path,MAX_PATH);
    if(!n||n>=MAX_PATH)return;
    auto dot=wcsrchr(path,L'.');if(dot)*dot=0;
    if(wcslen(path)+5>=MAX_PATH)return;
    wcscat_s(path,L".log");_wfopen_s(&log_file,path,L"w");
}
static void scan(){
    scanned=true;candidate=0;
    const auto base=reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if(!base||dos->e_magic!=IMAGE_DOS_SIGNATURE||dos->e_lfanew<0){strcpy_s(status,"Invalid executable");return;}
    auto nt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(base+dos->e_lfanew);
    if(nt->Signature!=IMAGE_NT_SIGNATURE||nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC){strcpy_s(status,"Invalid PE64");return;}
    const size_t image=nt->OptionalHeader.SizeOfImage;
    log("PE timestamp=%08lX image=%zu",nt->FileHeader.TimeDateStamp,image);
    auto sec=IMAGE_FIRST_SECTION(nt);std::vector<uintptr_t> matches;unsigned skipped=0;
    // Query each readable committed executable region; read only bounded ranges.
    for(unsigned i=0;i<nt->FileHeader.NumberOfSections;++i){
        if(!(sec[i].Characteristics&IMAGE_SCN_MEM_EXECUTE)||sec[i].VirtualAddress>=image)continue;
        uintptr_t p=base+sec[i].VirtualAddress,end=p+std::min<size_t>(sec[i].Misc.VirtualSize,image-sec[i].VirtualAddress);
        while(p<end){
            MEMORY_BASIC_INFORMATION mbi{};if(!VirtualQuery(reinterpret_cast<void*>(p),&mbi,sizeof(mbi))){++skipped;break;}
            uintptr_t next=std::min(end,reinterpret_cast<uintptr_t>(mbi.BaseAddress)+mbi.RegionSize);
            if(next<=p){++skipped;break;}
            DWORD prot=mbi.Protect&0xff;
            bool readable=mbi.State==MEM_COMMIT&&!(mbi.Protect&PAGE_GUARD)&&(prot==PAGE_EXECUTE_READ||prot==PAGE_EXECUTE_READWRITE||prot==PAGE_EXECUTE_WRITECOPY||prot==PAGE_READONLY||prot==PAGE_READWRITE||prot==PAGE_WRITECOPY);
            if(readable){
                constexpr size_t chunk=65536;
                std::vector<unsigned char> bytes(chunk+sizeof(signature));
                for(uintptr_t q=p;q<next;){
                    size_t count=std::min<size_t>(chunk,next-q),take=std::min<size_t>(count+sizeof(signature)-1,next-q);
                    SIZE_T got=0;
                    if(ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<void*>(q),bytes.data(),take,&got)&&got==take){
                        for(size_t j=0;j<count&&j+sizeof(signature)<=take;++j)
                            if(bytes[j]==signature[0]&&!memcmp(bytes.data()+j,signature,sizeof(signature)))matches.push_back(q+j);
                    }else ++skipped;
                    q+=count;
                }
            }else ++skipped;
            p=next;
        }
    }
    log("Publication matches=%zu unreadable ranges=%u",matches.size(),skipped);
    for(auto m:matches)log("Candidate RVA=%llX",static_cast<unsigned long long>(m-base));
    if(matches.size()!=1||skipped){strcpy_s(status,"Signature not uniquely verified; hook unavailable");return;}
    candidate=matches.front();strcpy_s(status,"Unique signature; ready for manual capture");
}
// Observe register values only. The hook library executes relocated instructions.
// Do not modify context, dereference the camera pointer or perform file I/O here.
static void observe(safetyhook::Context& ctx){
    if(!capture.load(std::memory_order_relaxed))return;
    hits.fetch_add(1,std::memory_order_relaxed);
    Sample s{};s.camera=ctx.rsi;s.tid=GetCurrentThreadId();
    memcpy(s.xyz,ctx.xmm0.f32,16);memcpy(s.q,ctx.xmm1.f32,16);
    uint32_t raw=static_cast<uint32_t>(ctx.rax);memcpy(&s.fov,&raw,4);
    float norm=0;bool valid=s.camera&&ctx.rdi==s.camera+0xa0&&std::isfinite(s.fov)&&s.fov>0&&s.fov<180;
    for(int i=0;i<4;++i){valid=valid&&std::isfinite(s.xyz[i])&&std::isfinite(s.q[i]);norm+=s.q[i]*s.q[i];}
    if(!valid||norm<.5f||norm>1.5f){invalid.fetch_add(1,std::memory_order_relaxed);return;}
    if(sample_mutex.try_lock()){latest=s;sample_mutex.unlock();}
}
static void overlay(reshade::api::effect_runtime*){
    ImGui::TextUnformatted("Odyssey Camera Control v0.3 - diagnostic");
    ImGui::TextWrapped("%s",status);
    if(!scanned&&ImGui::Button("Scan camera signature"))scan();
    if(candidate&&!hook&&ImGui::Button("Install observation hook")){
        log("Installing observation hook; original camera writes retained");
        auto result=safetyhook::MidHook::create(reinterpret_cast<void*>(candidate),observe);
        if(result){hook=new safetyhook::MidHook(std::move(*result));capture=true;strcpy_s(status,"Observation active");log("Hook installed");}
        else{log("Hook creation failed: %u",unsigned(result.error().type));strcpy_s(status,"Hook creation failed");}
    }
    if(hook){bool enabled=capture.load();if(ImGui::Checkbox("Capture camera values",&enabled))capture=enabled;
        ImGui::TextDisabled("Uncheck to stop sampling. Restart without add-on to remove hook.");}
    ImGui::Text("Hits %llu | invalid %llu",hits.load(),invalid.load());
    Sample s{};{std::lock_guard lock(sample_mutex);s=latest;}
    if(s.camera){ImGui::Text("Camera: %p",reinterpret_cast<void*>(s.camera));ImGui::Text("XYZ: %.3f %.3f %.3f",s.xyz[0],s.xyz[1],s.xyz[2]);ImGui::Text("Q: %.4f %.4f %.4f %.4f",s.q[0],s.q[1],s.q[2],s.q[3]);ImGui::Text("FOV (native): %.4f",s.fov);}
}
static void present(reshade::api::effect_runtime*){
    if(!capture.load())return;
    static ULONGLONG last=0;auto now=GetTickCount64();if(now-last<500)return;last=now;
    auto n=hits.load();if(n==last_logged)return;last_logged=n;
    Sample s{};{std::lock_guard lock(sample_mutex);s=latest;}
    log("hits=%llu invalid=%llu ptr=%p tid=%lu XYZ=%.6f %.6f %.6f Q=%.6f %.6f %.6f %.6f FOV=%.6f",n,invalid.load(),reinterpret_cast<void*>(s.camera),s.tid,s.xyz[0],s.xyz[1],s.xyz[2],s.q[0],s.q[1],s.q[2],s.q[3],s.fov);
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){
        wchar_t path[MAX_PATH]{};GetModuleFileNameW(nullptr,path,MAX_PATH);
        auto name=wcsrchr(path,L'\\');if(!name||_wcsicmp(name+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE;
        open_log(self);log("v0.3 loaded; no hook installed until manual activation");
        reshade::register_overlay("Odyssey Camera Control",overlay);
        reshade::register_event<reshade::addon_event::reshade_present>(present);
    }else if(reason==DLL_PROCESS_DETACH){
        capture=false;
        // Do not dynamically unload this experimental add-on during play.
        // Normal process termination does not require a hook reset.
        if(!reserved){if(hook){hook->reset();delete hook;hook=nullptr;}reshade::unregister_addon(self);}
        if(log_file){fclose(log_file);log_file=nullptr;}
    }
    return TRUE;
}
