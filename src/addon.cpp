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
extern "C" __declspec(dllexport) const char* DESCRIPTION="v0.4 experimental relative camera adjustments";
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
struct Controls {bool enabled=false;float horizontal=0,vertical=0,distance=0,fov=100;bool reverse=false;};
static Controls controls;
static uintptr_t selected=0;
static std::atomic<unsigned long long> applied{0},other_camera{0};
static float effective_xyz[3]{},effective_fov=0;
static constexpr float pi=3.14159265358979323846f;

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
// Preserve native computation and original writes; adjust only incoming register
// values at publication. No cached camera pointer is dereferenced. A single
// mutex protects settings and telemetry across game worker threads.
static void observe(safetyhook::Context& ctx){
    if(!capture.load(std::memory_order_relaxed))return;
    hits.fetch_add(1,std::memory_order_relaxed);
    Sample s{};s.camera=ctx.rsi;s.tid=GetCurrentThreadId();
    memcpy(s.xyz,ctx.xmm0.f32,16);memcpy(s.q,ctx.xmm1.f32,16);
    uint32_t raw=static_cast<uint32_t>(ctx.rax);memcpy(&s.fov,&raw,4);
    float norm=0;bool valid=s.camera&&ctx.rdi==s.camera+0xa0&&std::isfinite(s.fov)&&s.fov>0&&s.fov<180;
    for(int i=0;i<4;++i){valid=valid&&std::isfinite(s.xyz[i])&&std::isfinite(s.q[i]);norm+=s.q[i]*s.q[i];}
    if(!valid||norm<.5f||norm>1.5f){invalid.fetch_add(1,std::memory_order_relaxed);return;}
    std::lock_guard lock(sample_mutex);
    latest=s;
    for(int i=0;i<3;++i)effective_xyz[i]=s.xyz[i];
    effective_fov=s.fov;
    if(!controls.enabled)return;
    if(s.camera!=selected){other_camera.fetch_add(1,std::memory_order_relaxed);return;}
    // Odyssey is Z-up. Assume local +X right, +Y forward (verify in game).
    // Rotate local right/forward by the normalized native xyzw quaternion.
    float inv=1.0f/std::sqrt(norm);
    float x=s.q[0]*inv,y=s.q[1]*inv,z=s.q[2]*inv,w=s.q[3]*inv;
    float right[3]={1-2*(y*y+z*z),2*(x*y+z*w),2*(x*z-y*w)};
    float forward[3]={2*(x*y-z*w),1-2*(x*x+z*z),2*(y*z+x*w)};
    float sign=controls.reverse?-1.0f:1.0f;
    float output[3];
    for(int i=0;i<3;++i){
        output[i]=s.xyz[i]+sign*(right[i]*controls.horizontal-forward[i]*controls.distance)+(i==2?controls.vertical:0.0f);
        if(!std::isfinite(output[i]))return;
    }
    float fov=std::clamp(s.fov*controls.fov*.01f,15.0f*pi/180.0f,120.0f*pi/180.0f);
    if(!std::isfinite(fov))return;
    // Leave quaternion, fourth position component and upper RAX bits intact.
    for(int i=0;i<3;++i){ctx.xmm0.f32[i]=output[i];effective_xyz[i]=output[i];}
    if(controls.fov!=100.0f){uint32_t bits;memcpy(&bits,&fov,4);ctx.rax=(ctx.rax&~uintptr_t(0xffffffffu))|bits;effective_fov=fov;}
    applied.fetch_add(1,std::memory_order_relaxed);
}
static void overlay(reshade::api::effect_runtime*){
    ImGui::TextUnformatted("Odyssey Camera Control v0.4 - experimental live controls");
    ImGui::TextWrapped("%s",status);
    if(!scanned&&ImGui::Button("Scan camera signature"))scan();
    if(candidate&&!hook&&ImGui::Button("Install camera hook")){
        log("Installing observation hook; original camera writes retained");
        auto result=safetyhook::MidHook::create(reinterpret_cast<void*>(candidate),observe);
        if(result){hook=new safetyhook::MidHook(std::move(*result));capture=true;strcpy_s(status,"Camera hook active; adjustments disabled");log("Hook installed");}
        else{log("Hook creation failed: %u",unsigned(result.error().type));strcpy_s(status,"Hook creation failed");}
    }
    if(hook){
        std::lock_guard lock(sample_mutex);
        if(!selected&&latest.camera)selected=latest.camera;
        ImGui::Text("Selected camera: %p",reinterpret_cast<void*>(selected));
        if(ImGui::Button("Select current camera")){selected=latest.camera;controls.enabled=false;}
        if(selected)ImGui::Checkbox("Enable camera adjustments",&controls.enabled);
        ImGui::SliderFloat("Horizontal offset",&controls.horizontal,-2.0f,2.0f,"%.2f");
        ImGui::SliderFloat("Vertical offset",&controls.vertical,-1.5f,1.5f,"%.2f");
        ImGui::SliderFloat("Distance offset",&controls.distance,-3.0f,3.0f,"%.2f");
        ImGui::SliderFloat("FOV multiplier",&controls.fov,60.0f,160.0f,"%.0f%%");
        ImGui::Checkbox("Reverse horizontal / distance axes",&controls.reverse);
        if(ImGui::Button("Restore defaults"))controls=Controls{};
        ImGui::TextDisabled("Offsets are world units; positive distance moves backward (assumed axis).");
        ImGui::Text("Adjusted %llu | other camera %llu",applied.load(),other_camera.load());
        ImGui::Text("Output XYZ %.3f %.3f %.3f | FOV %.2f deg",effective_xyz[0],effective_xyz[1],effective_xyz[2],effective_fov*180.0f/pi);
    }
    ImGui::Text("Hits %llu | invalid %llu",hits.load(),invalid.load());
    Sample s{};{std::lock_guard lock(sample_mutex);s=latest;}
    if(s.camera){ImGui::Text("Camera: %p",reinterpret_cast<void*>(s.camera));ImGui::Text("XYZ: %.3f %.3f %.3f",s.xyz[0],s.xyz[1],s.xyz[2]);ImGui::Text("Q: %.4f %.4f %.4f %.4f",s.q[0],s.q[1],s.q[2],s.q[3]);ImGui::Text("FOV (native): %.2f deg",s.fov*180.0f/pi);}
}
static void present(reshade::api::effect_runtime*){
    if(!capture.load())return;
    static ULONGLONG last=0;auto now=GetTickCount64();if(now-last<500)return;last=now;
    auto n=hits.load();if(n==last_logged)return;last_logged=n;
    Sample s{};Controls cfg{};float out[3]{},of=0;{std::lock_guard lock(sample_mutex);s=latest;cfg=controls;memcpy(out,effective_xyz,sizeof(out));of=effective_fov;}
    log("adjusted=%llu other=%llu enabled=%d horizontal=%.3f vertical=%.3f distance=%.3f fov_multiplier=%.1f reverse=%d output=%.6f %.6f %.6f output_fov=%.6f",applied.load(),other_camera.load(),int(cfg.enabled),cfg.horizontal,cfg.vertical,cfg.distance,cfg.fov,int(cfg.reverse),out[0],out[1],out[2],of);
    log("hits=%llu invalid=%llu ptr=%p tid=%lu XYZ=%.6f %.6f %.6f Q=%.6f %.6f %.6f %.6f FOV=%.6f",n,invalid.load(),reinterpret_cast<void*>(s.camera),s.tid,s.xyz[0],s.xyz[1],s.xyz[2],s.q[0],s.q[1],s.q[2],s.q[3],s.fov);
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){
        wchar_t path[MAX_PATH]{};GetModuleFileNameW(nullptr,path,MAX_PATH);
        auto name=wcsrchr(path,L'\\');if(!name||_wcsicmp(name+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE;
        open_log(self);log("v0.4 loaded; no hook installed until manual activation");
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
