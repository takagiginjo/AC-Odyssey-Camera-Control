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
extern "C" __declspec(dllexport) const char* DESCRIPTION="v1.1-experimental persistent relative camera adjustments";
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
static Controls blended;
static bool auto_install=true,auto_select=true,config_loaded=false,auto_attempted=false;
static int blend_ms=250;
static ULONGLONG blend_tick=0,start_tick=0;
static bool dirty=false;
static ULONGLONG dirty_tick=0;
static wchar_t ini_path[MAX_PATH]{};
static char config_status[100]="Settings not loaded";
static void mark_dirty(){dirty=true;dirty_tick=GetTickCount64();}
static float load_float(const wchar_t* key,float fallback,float lo,float hi){
    wchar_t s[64]{},def[64]{};swprintf_s(def,L"%.6f",fallback);
    GetPrivateProfileStringW(L"Camera",key,def,s,64,ini_path);
    wchar_t* end=nullptr;float v=wcstof(s,&end);
    return end!=s&&*end==0&&std::isfinite(v)?std::clamp(v,lo,hi):fallback;
}
static void load_config(){
    config_loaded=true;start_tick=GetTickCount64();
    if(!ini_path[0])return;
    auto_install=GetPrivateProfileIntW(L"Camera",L"AutoInstall",1,ini_path)!=0;
    auto_select=GetPrivateProfileIntW(L"Camera",L"AutoSelect",1,ini_path)!=0;
    controls.enabled=GetPrivateProfileIntW(L"Camera",L"Enabled",0,ini_path)!=0;
    controls.reverse=GetPrivateProfileIntW(L"Camera",L"ReverseAxes",0,ini_path)!=0;
    controls.horizontal=load_float(L"Horizontal",0,-2,2);
    controls.vertical=load_float(L"Vertical",0,-1.5f,1.5f);
    controls.distance=load_float(L"Distance",0,-3,3);
    controls.fov=load_float(L"FOV",100,60,160);
    blend_ms=int(std::clamp(GetPrivateProfileIntW(L"Camera",L"BlendMs",250,ini_path),0u,2000u));
    strcpy_s(config_status,"Settings loaded");
}
static bool save_config(){
    if(!ini_path[0])return false;
    bool ok=true;
    auto put=[&](const wchar_t* key,float value){wchar_t s[64]{};swprintf_s(s,L"%.6f",value);if(!WritePrivateProfileStringW(L"Camera",key,s,ini_path))ok=false;};
    auto flag=[&](const wchar_t* key,int value){wchar_t s[32]{};swprintf_s(s,L"%d",value);if(!WritePrivateProfileStringW(L"Camera",key,s,ini_path))ok=false;};
    flag(L"AutoInstall",auto_install);flag(L"AutoSelect",auto_select);
    flag(L"Enabled",controls.enabled);flag(L"ReverseAxes",controls.reverse);
    put(L"Horizontal",controls.horizontal);put(L"Vertical",controls.vertical);
    put(L"Distance",controls.distance);put(L"FOV",controls.fov);flag(L"BlendMs",blend_ms);
    if(ok)dirty=false;else dirty_tick=GetTickCount64();
    strcpy_s(config_status,ok?"Settings saved":"Settings save failed");return ok;
}
static uintptr_t selected=0, pending_camera=0;
static ULONGLONG selected_seen=0,pending_first=0,pending_seen=0;
static unsigned pending_hits=0;
static std::atomic<unsigned long long> selections{0};
static void select_camera(uintptr_t p,ULONGLONG now){
    selected=p;selected_seen=now;pending_camera=0;pending_hits=0;
    blended=Controls{};blend_tick=0;++selections;
}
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
    if(wcslen(path)+5<MAX_PATH){wcscpy_s(ini_path,path);wcscat_s(ini_path,L".ini");}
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
// values at publication. Diagnostic reads only a live camera pointer on explicit request. A single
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
    auto now=GetTickCount64();
    if(s.camera==selected){
        if(now-selected_seen>1000){blended=Controls{};blend_tick=0;}
        selected_seen=now;pending_camera=0;pending_hits=0;
    }else if(auto_select&&(!selected||now-selected_seen>1000)){
        if(pending_camera!=s.camera||now-pending_seen>250){
            pending_camera=s.camera;pending_first=now;pending_hits=0;
        }
        pending_seen=now;++pending_hits;
        if(pending_hits>=8&&now-pending_first>=350)select_camera(s.camera,now);
    }
    if(s.camera!=selected){other_camera.fetch_add(1,std::memory_order_relaxed);return;}
    float dt=blend_tick?float(std::min<ULONGLONG>(now-blend_tick,100)):16.0f;blend_tick=now;
    float a=blend_ms?1.0f-std::exp(-3.0f*dt/float(blend_ms)):1.0f;
    float sign=controls.reverse?-1.0f:1.0f;
    auto approach=[&](float& value,float target){value+=(target-value)*a;if(std::abs(target-value)<0.0001f)value=target;};
    approach(blended.horizontal,controls.enabled?sign*controls.horizontal:0);
    approach(blended.vertical,controls.enabled?controls.vertical:0);
    approach(blended.distance,controls.enabled?sign*controls.distance:0);
    approach(blended.fov,controls.enabled?controls.fov:100);
    if(blended.horizontal==0&&blended.vertical==0&&blended.distance==0&&blended.fov==100)return;
    // Odyssey is Z-up. Assume local +X right, +Y forward (verify in game).
    // Rotate local right/forward by the normalized native xyzw quaternion.
    float inv=1.0f/std::sqrt(norm);
    float x=s.q[0]*inv,y=s.q[1]*inv,z=s.q[2]*inv,w=s.q[3]*inv;
    float right[3]={1-2*(y*y+z*z),2*(x*y+z*w),2*(x*z-y*w)};
    float forward[3]={2*(x*y-z*w),1-2*(x*x+z*z),2*(y*z+x*w)};
    float output[3];
    for(int i=0;i<3;++i){
        output[i]=s.xyz[i]+right[i]*blended.horizontal-forward[i]*blended.distance+(i==2?blended.vertical:0.0f);
        if(!std::isfinite(output[i]))return;
    }
    float fov=std::clamp(s.fov*blended.fov*.01f,15.0f*pi/180.0f,120.0f*pi/180.0f);
    if(!std::isfinite(fov))return;
    // Leave quaternion, fourth position component and upper RAX bits intact.
    for(int i=0;i<3;++i){ctx.xmm0.f32[i]=output[i];effective_xyz[i]=output[i];}
    if(blended.fov!=100.0f){uint32_t bits;memcpy(&bits,&fov,4);ctx.rax=(ctx.rax&~uintptr_t(0xffffffffu))|bits;effective_fov=fov;}
    applied.fetch_add(1,std::memory_order_relaxed);
}

static void install_camera(){
    if(!candidate||hook)return;
    unsigned char bytes[sizeof(signature)]{};SIZE_T got=0;
    if(!ReadProcessMemory(GetCurrentProcess(),(void*)candidate,bytes,sizeof(bytes),&got)||got!=sizeof(bytes)||memcmp(bytes,signature,sizeof(bytes))){
        strcpy_s(status,"Signature changed; installation refused");log("Hook refused: signature changed");return;
    }
    auto result=safetyhook::MidHook::create(reinterpret_cast<void*>(candidate),observe);
    if(result){hook=new safetyhook::MidHook(std::move(*result));capture=true;strcpy_s(status,"Camera hook active");log("Hook installed");}
    else{log("Hook creation failed: %u",unsigned(result.error().type));strcpy_s(status,"Hook creation failed");}
}
static void overlay(reshade::api::effect_runtime*){
    ImGui::TextUnformatted("Odyssey Camera Control v1.1-experimental");
    ImGui::TextWrapped("%s",status);
    if(!config_loaded){ImGui::TextUnformatted("Waiting for first present");return;}
    if(!hook&&ImGui::Button("Scan camera signature"))scan();
    if(candidate&&!hook&&ImGui::Button("Install camera hook"))install_camera();
    std::lock_guard lock(sample_mutex);
    bool changed=false;
    changed|=ImGui::Checkbox("Automatic hook on startup",&auto_install);
    if(ImGui::Checkbox("Automatically reacquire active camera",&auto_select)){
        if(auto_select)select_camera(0,0);
        changed=true;
    }
    if(hook){
        ImGui::Text("Selected camera: %p",(void*)selected);
        if(ImGui::Button("Select current camera"))select_camera(latest.camera,GetTickCount64());
        if(ImGui::Button("Reacquire camera"))select_camera(0,0);
        ImGui::Text("Selections: %llu | %s",selections.load(),selected&&GetTickCount64()-selected_seen<=1000?"active":"waiting for stable camera");
        changed|=ImGui::Checkbox("Enable camera adjustments",&controls.enabled);
        changed|=ImGui::SliderFloat("Horizontal offset",&controls.horizontal,-2.0f,2.0f,"%.2f");
        changed|=ImGui::SliderFloat("Vertical offset",&controls.vertical,-1.5f,1.5f,"%.2f");
        changed|=ImGui::SliderFloat("Distance offset",&controls.distance,-3.0f,3.0f,"%.2f");
        changed|=ImGui::SliderFloat("FOV multiplier",&controls.fov,60.0f,160.0f,"%.0f%%");
        changed|=ImGui::Checkbox("Reverse horizontal / distance axes",&controls.reverse);
        changed|=ImGui::SliderInt("Transition duration",&blend_ms,0,2000,"%d ms");
        if(ImGui::Button("Cinematic preset")){controls={true,-0.60f,-0.60f,0.46f,100,true};changed=true;}
        if(ImGui::Button("Restore defaults")){controls=Controls{};changed=true;}
        if(ImGui::Button("Immediate disable")){controls.enabled=false;blended=Controls{};changed=true;}
        ImGui::Text("Adjusted %llu | other camera %llu",applied.load(),other_camera.load());
        ImGui::Text("Output XYZ %.3f %.3f %.3f | FOV %.2f deg",effective_xyz[0],effective_xyz[1],effective_xyz[2],effective_fov*180.0f/pi);
    }
    if(changed)mark_dirty();
    if(ImGui::Button("Save settings now"))save_config();
    ImGui::TextUnformatted(config_status);
    ImGui::Text("Hits %llu | invalid %llu",hits.load(),invalid.load());
    ImGui::TextDisabled("Native collision behavior unchanged; clipping remains possible.");
}
static void present(reshade::api::effect_runtime*){
    if(!config_loaded){std::lock_guard lock(sample_mutex);load_config();}
    if(auto_install&&!auto_attempted&&GetTickCount64()-start_tick>=2000){
        auto_attempted=true;
        if(!hook){if(!candidate)scan();install_camera();}
    }
    {std::lock_guard lock(sample_mutex);if(dirty&&GetTickCount64()-dirty_tick>=750)save_config();}
    if(!capture.load())return;
    static ULONGLONG last=0;auto now=GetTickCount64();if(now-last<500)return;last=now;
    auto n=hits.load();if(n==last_logged)return;last_logged=n;
    Sample s{};Controls cfg{};float out[3]{},of=0;{std::lock_guard lock(sample_mutex);s=latest;cfg=controls;memcpy(out,effective_xyz,sizeof(out));of=effective_fov;}
    log("reacquisitions=%llu",selections.load());
    log("adjusted=%llu other=%llu enabled=%d horizontal=%.3f vertical=%.3f distance=%.3f fov_multiplier=%.1f reverse=%d output=%.6f %.6f %.6f output_fov=%.6f",applied.load(),other_camera.load(),int(cfg.enabled),cfg.horizontal,cfg.vertical,cfg.distance,cfg.fov,int(cfg.reverse),out[0],out[1],out[2],of);
    log("hits=%llu invalid=%llu ptr=%p tid=%lu XYZ=%.6f %.6f %.6f Q=%.6f %.6f %.6f %.6f FOV=%.6f",n,invalid.load(),reinterpret_cast<void*>(s.camera),s.tid,s.xyz[0],s.xyz[1],s.xyz[2],s.q[0],s.q[1],s.q[2],s.q[3],s.fov);
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){
        wchar_t path[MAX_PATH]{};GetModuleFileNameW(nullptr,path,MAX_PATH);
        auto name=wcsrchr(path,L'\\');if(!name||_wcsicmp(name+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE;
        open_log(self);log("v1.1-experimental loaded; automatic activation deferred until present");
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
