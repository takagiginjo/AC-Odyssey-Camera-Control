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
extern "C" __declspec(dllexport) const char* DESCRIPTION="v0.9 experimental relative camera adjustments";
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
static std::atomic<bool> inspect_requested{false},inspect_done{false};
struct TableSnapshot {uintptr_t object=0,table=0;uintptr_t targets[8]{};bool read_ok[8]{};bool table_ok=false;};
static TableSnapshot inspection{};
static constexpr unsigned slots[]={0x140,0x228,0x2c0,0x328,0x360,0x3b0,0x128,0x2b0};
static bool guarded_read(uintptr_t a,void* dst,size_t n){
    SIZE_T got=0;return a&&ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<const void*>(a),dst,n,&got)&&got==n;
}
static void inspect_live(uintptr_t object){
    // Called only within the established publication callback, while the native
    // camera object is live. No invocation of virtual functions, no writes.
    TableSnapshot t{};t.object=object;
    t.table_ok=guarded_read(object,&t.table,sizeof(t.table))&&t.table!=0;
    if(t.table_ok)for(unsigned i=0;i<8;++i)t.read_ok[i]=guarded_read(t.table+slots[i],&t.targets[i],sizeof(uintptr_t));
    inspection=t;inspect_done.store(true,std::memory_order_release);
}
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
    if(inspect_requested.exchange(false,std::memory_order_acq_rel))inspect_live(s.camera);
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

static std::atomic<int> dump_status{0}; // 0 idle, 1 queued, 2 saved, -1 failed
static bool export_targets(){
    const uintptr_t base=reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    if(!base||!candidate)return false;
    auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    auto nt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(base+dos->e_lfanew);
    if(nt->FileHeader.TimeDateStamp!=0x6198213B||nt->OptionalHeader.SizeOfImage!=0x11BDF000||candidate-base!=0xF675CE5)return false;
    // Direct rel32 jump destinations from v0.9 and previously observed
    // camera calculation region. Fixed build only. Do not execute these targets.
    constexpr DWORD targets[]={0xF675C20,0xF672920,0xF66E821};
    constexpr const char* labels[]={"publication owner","virtual slot 360 implementation","earlier offset calculation"};
    constexpr DWORD lengths[]={0x900,0x1000,0x900};
    // Verify both direct jump encodings before trusting the fixed destinations.
    constexpr DWORD stubs[]={0x1572CE0,0x15716A0};
    for(unsigned i=0;i<2;++i){
        unsigned char b[5]{};
        if(!guarded_read(base+stubs[i],b,5)||b[0]!=0xe9)return false;
        int32_t delta=0;memcpy(&delta,b+1,4);
        if(int64_t(stubs[i])+5+delta!=targets[i])return false;
    }
    wchar_t path[MAX_PATH]{};
    DWORD n=GetModuleFileNameW(nullptr,path,MAX_PATH);
    if(!n||n>=MAX_PATH)return false;
    auto slash=wcsrchr(path,L'\\');if(!slash)return false;
    slash[1]=0;
    if(wcslen(path)+32>=MAX_PATH)return false;
    wcscat_s(path,L"OdysseyCameraNative.txt");
    FILE* out=nullptr;if(_wfopen_s(&out,path,L"w")||!out)return false;
    fprintf(out,"Odyssey v0.9 camera target diagnostic\nPE timestamp=%08lX image=%08lX\nImage-relative addresses; live executable bytes, not necessarily pristine.\n",nt->FileHeader.TimeDateStamp,nt->OptionalHeader.SizeOfImage);
    unsigned count=0;
    auto secs=IMAGE_FIRST_SECTION(nt);
    for(unsigned i=0;i<3;++i){
        DWORD lead=targets[i],lo=i==2?lead-0x300:lead,hi=lo+lengths[i];
        DWORD64 owner=0;auto rf=RtlLookupFunctionEntry(base+lead,&owner,nullptr);
        fprintf(out,"LEAD %s target=%08lX\n",labels[i],lead);
        if(rf&&owner==base&&rf->BeginAddress<=lead&&rf->EndAddress>lead&&rf->EndAddress<=nt->OptionalHeader.SizeOfImage){
            fprintf(out,"UNWIND begin=%08lX end=%08lX info=%08lX\n",rf->BeginAddress,rf->EndAddress,rf->UnwindData);
            // Unwind metadata often describes only a split fragment.
            // Keep a bounded neighborhood covering adjacent control-flow fragments.
            lo=std::min(lo,rf->BeginAddress);
            hi=std::max(hi,rf->EndAddress);
            if(hi-lo>16384){lo=i==2?lead-0x300:lead;hi=lo+lengths[i];}
        }else fprintf(out,"No matching unwind range; bounded entry window\n");
        fprintf(out,"Raw neighborhood may contain multiple function fragments or data; boundaries unverified\n");
        bool ok=false;
        for(unsigned j=0;j<nt->FileHeader.NumberOfSections;++j){
            auto& s=secs[j];uint64_t end=uint64_t(s.VirtualAddress)+s.Misc.VirtualSize;
            if((s.Characteristics&IMAGE_SCN_MEM_EXECUTE)&&lead>=s.VirtualAddress&&lead<end){
                lo=std::max(lo,s.VirtualAddress);hi=DWORD(std::min<uint64_t>(hi,std::min<uint64_t>(end,nt->OptionalHeader.SizeOfImage)));ok=lo<=lead&&lead<hi;break;
            }
        }
        if(!ok){fprintf(out,"SKIPPED non-executable region\n");continue;}
        std::vector<unsigned char> bytes(hi-lo);
        if(!guarded_read(base+lo,bytes.data(),bytes.size())){fprintf(out,"READ FAILED\n");continue;}
        fprintf(out,"BEGIN CODE %08lX %08lX size=%zu\n",lo,hi,bytes.size());
        for(size_t j=0;j<bytes.size();j+=16){
            fprintf(out,"%08lX:",lo+DWORD(j));
            for(size_t k=j;k<std::min(j+16,bytes.size());++k)fprintf(out," %02X",unsigned(bytes[k]));
            fputc('\n',out);
        }
        fprintf(out,"END CODE\n");++count;
    }
    fprintf(out,"DONE regions=%u/3\n",count);
    bool ok=ferror(out)==0;if(fclose(out)!=0)ok=false;
    log("Native export regions=%u/3 success=%d",count,int(ok));
    return ok&&count==3;
}
static void overlay(reshade::api::effect_runtime*){
    ImGui::TextUnformatted("Odyssey Camera Control v0.9 - experimental live controls");
    ImGui::TextWrapped("%s",status);
    if(!scanned&&ImGui::Button("Scan camera signature"))scan();
    if(candidate&&dump_status.load()!=1&&ImGui::Button("Export native camera code (read-only)"))dump_status=1;
    if(dump_status.load()==1)ImGui::TextUnformatted("Export queued for next present.");
    if(dump_status.load()==2)ImGui::TextUnformatted("Saved OdysseyCameraNative.txt in game directory.");
    if(dump_status.load()==-1)ImGui::TextUnformatted("Export incomplete or failed; check log and output file.");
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
    if(hook){
        ImGui::Separator();
        ImGui::TextUnformatted("Read-only camera table diagnostic");
        if(ImGui::Button("Inspect camera virtual table")){
            std::lock_guard lock(sample_mutex);
            controls.enabled=false;
            inspect_done=false;inspect_requested=true;
        }
        ImGui::TextDisabled("Uses the existing hook only. Adjustments disabled on request.");
        if(inspect_requested.load())ImGui::TextUnformatted("Waiting for live camera update...");
        else if(inspect_done.load())ImGui::TextUnformatted("Captured; log will be written on next present.");
    }
    ImGui::Text("Hits %llu | invalid %llu",hits.load(),invalid.load());
    Sample s{};{std::lock_guard lock(sample_mutex);s=latest;}
    if(s.camera){ImGui::Text("Camera: %p",reinterpret_cast<void*>(s.camera));ImGui::Text("XYZ: %.3f %.3f %.3f",s.xyz[0],s.xyz[1],s.xyz[2]);ImGui::Text("Q: %.4f %.4f %.4f %.4f",s.q[0],s.q[1],s.q[2],s.q[3]);ImGui::Text("FOV (native): %.2f deg",s.fov*180.0f/pi);}
}
static void present(reshade::api::effect_runtime*){
    if(dump_status.load()==1)dump_status=export_targets()?2:-1;
    if(!capture.load())return;
    if(inspect_done.load(std::memory_order_acquire)){
        TableSnapshot t{};bool ready=false;
        {std::lock_guard lock(sample_mutex);if(inspect_done.exchange(false)){t=inspection;ready=true;}}
        if(ready){
            const uintptr_t base=reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
            auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
            auto nt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(base+dos->e_lfanew);
            const size_t size=nt->OptionalHeader.SizeOfImage;
            log("VTABLE object=%p table=%p ok=%d",(void*)t.object,(void*)t.table,int(t.table_ok));
            for(unsigned i=0;i<8;++i){
                auto target=t.targets[i];bool in_image=target>=base&&target-base<size;
                MEMORY_BASIC_INFORMATION mbi{};bool exec=false;
                if(target&&VirtualQuery((void*)target,&mbi,sizeof(mbi))){
                    DWORD p=mbi.Protect&0xff;
                    exec=mbi.State==MEM_COMMIT&&!(mbi.Protect&PAGE_GUARD)&&(p==PAGE_EXECUTE||p==PAGE_EXECUTE_READ||p==PAGE_EXECUTE_READWRITE||p==PAGE_EXECUTE_WRITECOPY);
                }
                log("VTABLE slot=+%X ok=%d target=%p in_image=%d executable=%d RVA=%llX",slots[i],int(t.read_ok[i]),(void*)target,int(in_image),int(exec),(unsigned long long)(in_image?target-base:0));
            }
            log("VTABLE END");
        }
    }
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
        open_log(self);log("v0.9 loaded; no hook installed until manual activation");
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
