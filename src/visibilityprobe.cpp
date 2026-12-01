#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d11_1.h>
#include <wrl/client.h>
#define ImTextureID ImU64
#include <imgui.h>
#include <reshade.hpp>
#include <d3dcompiler.h>
#include <mutex>
#include <atomic>
#include <unordered_map>
#include <vector>
#include <array>
#include <string>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <algorithm>
using namespace reshade::api;
using Microsoft::WRL::ComPtr;
extern "C" __declspec(dllexport) const char* NAME="Odyssey Visibility Probe";
extern "C" __declspec(dllexport) const char* DESCRIPTION="v1.3.1 read-only D3D11 draw-state and constant-buffer comparison";
static std::mutex mx;
static std::atomic<bool> armed{false};
static int phase=-1;
static ULONGLONG ready=0;
static unsigned frames=0;
static uint64_t generation=0;
struct Pending {uint64_t generation=0;std::vector<unsigned> ids;};
static std::unordered_map<command_list*,Pending> recording,finished;
static constexpr unsigned max_draws=2000,max_buffers=4096,max_bytes=65536;
struct Shader {uint64_t hash;std::vector<unsigned char> code;};
static std::unordered_map<uint64_t,Shader> shaders;
static size_t code_bytes=0;
static uint64_t hash(const void* data,size_t n){uint64_t h=14695981039346656037ull;auto p=(const unsigned char*)data;for(size_t i=0;i<n;++i){h^=p[i];h*=1099511628211ull;}return h;}
struct Buffer {ComPtr<ID3D11Buffer> staging;uint32_t bytes=0;bool submitted=false;std::vector<unsigned char> data;};
struct Ref {unsigned id,first,count;};
struct Draw {uint64_t ps=0,vs=0,rt=0,ds=0,vb=0,ib=0,blend=0;unsigned count=0,instances=0,first=0;int base=0;unsigned indexed=0,mask=0,deferred=0;float factor[4]{};Ref cb[2][14]{};};
struct Capture {std::vector<Draw> draws;std::vector<Buffer> buffers;unsigned dropped=0,failed=0,deferred=0,executed=0,unsubmitted=0,filtered=0;size_t bytes=0;};
static Capture cap[2];
static char status[180]="Capture the same stationary scene in two visibility states.";
static void init_pipeline(device* d,pipeline_layout,uint32_t n,const pipeline_subobject* subs,pipeline p){
    if(d->get_api()!=device_api::d3d11)return;
    for(uint32_t i=0;i<n;++i){
        if((subs[i].type!=pipeline_subobject_type::pixel_shader&&subs[i].type!=pipeline_subobject_type::vertex_shader)||!subs[i].data||!subs[i].count)continue;
        auto& s=*static_cast<const shader_desc*>(subs[i].data);
        if(!s.code||s.code_size<4||s.code_size>1024*1024||memcmp(s.code,"DXBC",4))continue;
        std::lock_guard lock(mx);if(shaders.contains(p.handle)||shaders.size()>=20000||code_bytes+s.code_size>128ull*1024*1024)continue;
        auto b=static_cast<const unsigned char*>(s.code);shaders.emplace(p.handle,Shader{hash(b,s.code_size),{b,b+s.code_size}});code_bytes+=s.code_size;
    }
}
static void destroy_pipeline(device*,pipeline p){std::lock_guard lock(mx);auto it=shaders.find(p.handle);if(it!=shaders.end()){code_bytes-=it->second.code.size();shaders.erase(it);}}
static uint64_t shader_hash(IUnknown* p){auto it=shaders.find(reinterpret_cast<uint64_t>(p));return it==shaders.end()?0:it->second.hash;}
static unsigned snapshot(ID3D11DeviceContext* ctx,ID3D11Buffer* src,Capture& c,command_list* cmd,bool deferred){
    if(!src)return 0;
    if(c.buffers.size()>=max_buffers){++c.dropped;return 0;}
    D3D11_BUFFER_DESC desc{};src->GetDesc(&desc);
    if(!desc.ByteWidth||desc.ByteWidth>max_bytes||c.bytes+desc.ByteWidth>96ull*1024*1024){++c.dropped;return 0;}
    ComPtr<ID3D11Device> dev;ctx->GetDevice(dev.GetAddressOf());
    D3D11_BUFFER_DESC sd{};sd.ByteWidth=desc.ByteWidth;sd.Usage=D3D11_USAGE_STAGING;sd.CPUAccessFlags=D3D11_CPU_ACCESS_READ;
    Buffer b{};b.bytes=desc.ByteWidth;
    if(FAILED(dev->CreateBuffer(&sd,nullptr,b.staging.GetAddressOf()))){++c.failed;return 0;}
    ctx->CopyResource(b.staging.Get(),src);b.submitted=!deferred;c.bytes+=b.bytes;c.buffers.push_back(std::move(b));
    unsigned id=unsigned(c.buffers.size());
    if(deferred){auto& p=recording[cmd];if(p.generation!=generation)p=Pending{generation,{}};p.ids.push_back(id);}
    return id;
}
static void observe(command_list* cmd,unsigned count,unsigned instances,unsigned first,int base,bool indexed){
    if(!armed.load(std::memory_order_relaxed)||cmd->get_device()->get_api()!=device_api::d3d11)return;
    std::lock_guard lock(mx);if(phase<0||GetTickCount64()<ready||frames!=0)return;
    auto ctx=reinterpret_cast<ID3D11DeviceContext*>(cmd->get_native());if(!ctx)return;
    auto& c=cap[phase];
    const bool deferred=ctx->GetType()==D3D11_DEVICE_CONTEXT_DEFERRED;
    if(!indexed||count<12){++c.filtered;return;}
    if(deferred)++c.deferred;
    if(c.draws.size()>=max_draws){++c.dropped;return;}
    Draw row{};row.count=count;row.instances=instances;row.first=first;row.base=base;row.indexed=indexed;row.deferred=deferred;
    ComPtr<ID3D11PixelShader> ps;ComPtr<ID3D11VertexShader> vs;
    ctx->PSGetShader(ps.GetAddressOf(),nullptr,nullptr);ctx->VSGetShader(vs.GetAddressOf(),nullptr,nullptr);
    if(!ps)return;
    row.ps=shader_hash(ps.Get());row.vs=shader_hash(vs.Get());
    ComPtr<ID3D11RenderTargetView> rt;ComPtr<ID3D11DepthStencilView> ds;
    ctx->OMGetRenderTargets(1,rt.GetAddressOf(),ds.GetAddressOf());
    row.rt=reinterpret_cast<uint64_t>(rt.Get());row.ds=reinterpret_cast<uint64_t>(ds.Get());
    ComPtr<ID3D11BlendState> blend;ctx->OMGetBlendState(blend.GetAddressOf(),row.factor,&row.mask);row.blend=reinterpret_cast<uint64_t>(blend.Get());
    ComPtr<ID3D11Buffer> vb,ib;UINT stride=0,offset=0;DXGI_FORMAT fmt{};
    ctx->IAGetVertexBuffers(0,1,vb.GetAddressOf(),&stride,&offset);ctx->IAGetIndexBuffer(ib.GetAddressOf(),&fmt,&offset);
    row.vb=reinterpret_cast<uint64_t>(vb.Get());row.ib=reinterpret_cast<uint64_t>(ib.Get());
    // Record draw identity even after the buffer budget is exhausted.
    // Capture bound ranges via Context1; copy the entire underlying resource.
    ComPtr<ID3D11DeviceContext1> c1;ctx->QueryInterface(IID_PPV_ARGS(c1.GetAddressOf()));
    for(unsigned stage=0;stage<2;++stage){
        ID3D11Buffer* raw[14]{};UINT firsts[14]{},counts[14]{};
        if(c1){if(stage==0)c1->VSGetConstantBuffers1(0,14,raw,firsts,counts);else c1->PSGetConstantBuffers1(0,14,raw,firsts,counts);}
        else{if(stage==0)ctx->VSGetConstantBuffers(0,14,raw);else ctx->PSGetConstantBuffers(0,14,raw);}
        for(unsigned i=0;i<14;++i)if(raw[i]){
            row.cb[stage][i]={snapshot(ctx,raw[i],c,cmd,deferred),firsts[i],counts[i]};raw[i]->Release();
        }
    }
    c.draws.push_back(row);
}
static bool draw(command_list* c,uint32_t n,uint32_t instances,uint32_t first,uint32_t){observe(c,n,instances,first,0,false);return false;}
static bool indexed(command_list* c,uint32_t n,uint32_t instances,uint32_t first,int32_t base,uint32_t){observe(c,n,instances,first,base,true);return false;}
// ReShade 6.8 D3D11 FinishCommandList emits (finished list, deferred
// context); ExecuteCommandList emits (executing context, finished list).
// Propagate nested deferred submissions until an immediate execution occurs.
static void secondary(command_list* dst,command_list* src){
    std::lock_guard lock(mx);
    if(!armed.load()||phase<0)return;
    auto rec=recording.find(src);
    if(rec!=recording.end()&&rec->second.generation==generation){
        // FinishCommandList transfers recorded snapshots to the immutable list.
        finished[dst]=std::move(rec->second);recording.erase(rec);return;
    }
    auto it=finished.find(src);
    if(it==finished.end()||it->second.generation!=generation)return;
    auto ctx=reinterpret_cast<ID3D11DeviceContext*>(dst->get_native());
    if(!ctx)return;
    if(ctx->GetType()==D3D11_DEVICE_CONTEXT_DEFERRED){
        auto& p=recording[dst];if(p.generation!=generation)p=Pending{generation,{}};
        p.ids.insert(p.ids.end(),it->second.ids.begin(),it->second.ids.end());return;
    }
    auto& c=cap[phase];++c.executed;
    for(auto id:it->second.ids)if(id&&id<=c.buffers.size())c.buffers[id-1].submitted=true;
}
static void destroy_list(command_list* cmd){std::lock_guard lock(mx);recording.erase(cmd);finished.erase(cmd);}
static void reset_list(command_list* cmd){std::lock_guard lock(mx);recording.erase(cmd);}
static void present(effect_runtime* rt){
    if(!armed.load())return;
    std::lock_guard lock(mx);if(phase<0||GetTickCount64()<ready)return;
    // First present after countdown starts collection on the following full
    // frame. Second present ends collection. No synchronous GPU map in draw.
    if(frames==1){frames=0;return;}
    if(frames==0){
        frames=2;armed=false;
        auto ctx=reinterpret_cast<ID3D11DeviceContext*>(rt->get_command_queue()->get_immediate_command_list()->get_native());
        auto& c=cap[phase];
        if(ctx)for(auto& b:c.buffers){
            if(!b.submitted){++c.unsubmitted;b.staging.Reset();continue;}
            D3D11_MAPPED_SUBRESOURCE m{};
            if(SUCCEEDED(ctx->Map(b.staging.Get(),0,D3D11_MAP_READ,0,&m))){auto p=static_cast<const unsigned char*>(m.pData);b.data.assign(p,p+b.bytes);ctx->Unmap(b.staging.Get(),0);}else ++c.failed;
            b.staging.Reset();
        }
        sprintf_s(status,"Captured %zu draws, %zu buffers, %u dropped, %u failures, %u deferred draws",c.draws.size(),c.buffers.size(),c.dropped,c.failed,c.deferred);recording.clear();finished.clear();phase=-1;
    }
}
static void start(int p){recording.clear();finished.clear();++generation;cap[p]=Capture{};phase=p;frames=1;ready=GetTickCount64()+3000;armed=true;strcpy_s(status,"Close overlay now; capturing one frame after 3 seconds.");}
static void export_capture(){
    wchar_t dir[MAX_PATH]{};auto n=GetModuleFileNameW(nullptr,dir,MAX_PATH);if(!n||n>=MAX_PATH)return;
    auto slash=wcsrchr(dir,L'\\');if(!slash)return;slash[1]=0;if(wcslen(dir)+80>=MAX_PATH)return;
    wcscat_s(dir,L"OdysseyVisibilityCapture_v131");CreateDirectoryW(dir,nullptr);
    wchar_t path[MAX_PATH]{};unsigned errors=0;
    auto open=[&](const wchar_t* name){swprintf_s(path,L"%ls\\%ls",dir,name);FILE* f=nullptr;if(_wfopen_s(&f,path,L"wb"))++errors;return f;};
    for(unsigned p=0;p<2;++p){
        wchar_t name[64];swprintf_s(name,L"phase%u.csv",p);FILE* f=open(name);
        if(f){
            fprintf(f,"draw,ps,vs,rt,ds,vb,ib,blend,mask,factor0,factor1,factor2,factor3,indexed,count,instances,first,base,deferred");
            for(unsigned st=0;st<2;++st)for(unsigned i=0;i<14;++i)fprintf(f,",%s%u_id,%s%u_first,%s%u_count",st?"ps":"vs",i,st?"ps":"vs",i,st?"ps":"vs",i);
            fputc('\n',f);
            for(size_t i=0;i<cap[p].draws.size();++i){auto& d=cap[p].draws[i];
                fprintf(f,"%zu,%016llX,%016llX,%llX,%llX,%llX,%llX,%llX,%u,%g,%g,%g,%g,%u,%u,%u,%u,%d,%u",i,(unsigned long long)d.ps,(unsigned long long)d.vs,(unsigned long long)d.rt,(unsigned long long)d.ds,(unsigned long long)d.vb,(unsigned long long)d.ib,(unsigned long long)d.blend,d.mask,d.factor[0],d.factor[1],d.factor[2],d.factor[3],d.indexed,d.count,d.instances,d.first,d.base,d.deferred);
                for(auto& stage:d.cb)for(auto& b:stage)fprintf(f,",%u,%u,%u",b.id,b.first,b.count);fputc('\n',f);
            }fclose(f);
        }
        swprintf_s(name,L"phase%u_buffers.bin",p);f=open(name);
        if(f){for(unsigned i=0;i<cap[p].buffers.size();++i){auto& b=cap[p].buffers[i];uint32_t hdr[]={i+1,uint32_t(b.data.size())};fwrite(hdr,4,2,f);if(!b.data.empty())fwrite(b.data.data(),1,b.data.size(),f);}fclose(f);}
    }
    FILE* meta=open(L"summary.txt");if(meta){for(unsigned p=0;p<2;++p)fprintf(meta,"phase %u: draws=%zu buffers=%zu dropped=%u failed=%u deferred=%u executed_lists=%u unsubmitted_buffers=%u filtered=%u\n",p,cap[p].draws.size(),cap[p].buffers.size(),cap[p].dropped,cap[p].failed,cap[p].deferred,cap[p].executed,cap[p].unsubmitted,cap[p].filtered);fclose(meta);}
    std::unordered_map<uint64_t,bool> used;for(auto& c:cap)for(auto& d:c.draws){used[d.ps]=true;used[d.vs]=true;}
    for(auto& [handle,s]:shaders)if(used.contains(s.hash)){
        ID3DBlob* blob=nullptr;if(SUCCEEDED(D3DDisassemble(s.code.data(),s.code.size(),0,nullptr,&blob))&&blob){
            wchar_t name[64];swprintf_s(name,L"shader_%016llX.asm",(unsigned long long)s.hash);FILE* f=open(name);if(f){fwrite(blob->GetBufferPointer(),1,blob->GetBufferSize(),f);fclose(f);}blob->Release();
        }
    }
    sprintf_s(status,"Export complete; %u file open errors.",errors);
}
static void overlay(effect_runtime*){
    std::lock_guard lock(mx);
    ImGui::TextUnformatted("Odyssey Visibility Probe v1.3.1");
    ImGui::TextWrapped("%s",status);
    if(phase<0){
        if(ImGui::Button("Capture visible object"))start(0);
        if(ImGui::Button("Capture faded object"))start(1);
        if(ImGui::Button("Export visibility capture"))export_capture();
    }else if(ImGui::Button("Cancel capture")){armed=false;cap[phase]=Capture{};recording.clear();finished.clear();phase=-1;}
    ImGui::Text("Visible draws: %zu | faded draws: %zu",cap[0].draws.size(),cap[1].draws.size());
    ImGui::TextDisabled("Read-only. Single-frame GPU buffer copies can cause a temporary hitch.");
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){
        wchar_t path[MAX_PATH]{};GetModuleFileNameW(nullptr,path,MAX_PATH);auto name=wcsrchr(path,L'\\');if(!name||_wcsicmp(name+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE;
        reshade::register_event<reshade::addon_event::init_pipeline>(init_pipeline);
        reshade::register_event<reshade::addon_event::destroy_pipeline>(destroy_pipeline);
        reshade::register_event<reshade::addon_event::execute_secondary_command_list>(secondary);
        reshade::register_event<reshade::addon_event::destroy_command_list>(destroy_list);
        reshade::register_event<reshade::addon_event::reset_command_list>(reset_list);
        reshade::register_event<reshade::addon_event::draw>(draw);
        reshade::register_event<reshade::addon_event::draw_indexed>(indexed);
        reshade::register_event<reshade::addon_event::reshade_present>(present);
        reshade::register_overlay("Odyssey Visibility Probe",overlay);
    }else if(reason==DLL_PROCESS_DETACH&&!reserved){armed=false;reshade::unregister_addon(self);}
    return TRUE;
}
