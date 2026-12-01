#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d11.h>
#include <wrl/client.h>
#define ImTextureID ImU64
#include <imgui.h>
#include <reshade.hpp>
#include <d3dcompiler.h>
#include <atomic>
#include <mutex>
#include <unordered_map>
#include <vector>
#include <algorithm>
#include <tuple>
#include <cstdint>
#include <cstdio>
#include <cstring>
using namespace reshade::api;
using Microsoft::WRL::ComPtr;
extern "C" __declspec(dllexport) const char* NAME="Odyssey Pass Isolation";
extern "C" __declspec(dllexport) const char* DESCRIPTION="v1.8 depth and color indexed geometry correlation";
struct Shader{uint64_t hash;std::vector<unsigned char> code;};
struct Key{
    uint64_t ps=0,vs=0,vb=0,ib=0;
    uint32_t count=0,first=0,instances=0,firstInstance=0,pass=0; uint64_t depth=0;
    int32_t base=0;
    auto tie()const{return std::tie(ps,vs,vb,ib,count,first,instances,firstInstance,base,pass,depth);}
    bool operator==(const Key& b)const{return tie()==b.tie();}
    bool operator<(const Key& b)const{return tie()<b.tie();}
};
struct KeyHash{size_t operator()(const Key& k)const{
    uint64_t h=14695981039346656037ull;
    auto mix=[&](uint64_t v){h=(h^v)*1099511628211ull;};
    mix(k.ps);mix(k.vs);mix(k.vb);mix(k.ib);mix(k.count);mix(k.first);mix(k.instances);mix(k.firstInstance);mix(uint32_t(k.base));mix(k.pass);mix(k.depth);return size_t(h);
}};
struct Item{Key key;unsigned hits;};
static std::mutex mx;
static std::atomic<bool> active{false};
static std::unordered_map<uint64_t,Shader> shaders;
static size_t shaderBytes=0;
static std::unordered_map<Key,unsigned,KeyHash> collecting;
static std::vector<Item> frozen;
static std::vector<uint64_t> groups;
static std::vector<Key> members;
static bool capture=false,hide=false,exact=false; static int filter=0; static unsigned long long passHits[3]{};
static ULONGLONG captureStart=0,captureEnd=0;
static int groupLo=0,groupHi=0,drawLo=0,drawHi=0;
static unsigned long long observed=0,suppressed=0,dropped=0;
static char status[200]="Capture a stationary scene, then hide ranges.";
static uint64_t fnv(const void* p,size_t n){uint64_t h=14695981039346656037ull;auto b=(const unsigned char*)p;for(size_t i=0;i<n;++i){h^=b[i];h*=1099511628211ull;}return h;}
static void init_pipeline(device* d,pipeline_layout,uint32_t n,const pipeline_subobject* subs,pipeline p){
    if(d->get_api()!=device_api::d3d11)return;
    for(uint32_t i=0;i<n;++i){
        if((subs[i].type!=pipeline_subobject_type::pixel_shader&&subs[i].type!=pipeline_subobject_type::vertex_shader)||!subs[i].data||!subs[i].count)continue;
        auto& s=*static_cast<const shader_desc*>(subs[i].data);
        if(!s.code||s.code_size<4||s.code_size>1024*1024||memcmp(s.code,"DXBC",4))continue;
        std::lock_guard lock(mx);
        if(shaders.contains(p.handle)||shaders.size()>=20000||shaderBytes+s.code_size>128ull*1024*1024)continue;
        auto b=static_cast<const unsigned char*>(s.code);
        shaders.emplace(p.handle,Shader{fnv(b,s.code_size),{b,b+s.code_size}});shaderBytes+=s.code_size;
    }
}
static void destroy_pipeline(device*,pipeline p){std::lock_guard lock(mx);auto it=shaders.find(p.handle);if(it!=shaders.end()){shaderBytes-=it->second.code.size();shaders.erase(it);}}
static uint64_t shader_hash(IUnknown* p){auto it=shaders.find(reinterpret_cast<uint64_t>(p));return it==shaders.end()?0:it->second.hash;}
static bool indexed(command_list* cmd,uint32_t n,uint32_t instances,uint32_t first,int32_t base,uint32_t firstInstance){
    if(!active.load(std::memory_order_relaxed)||n<3||cmd->get_device()->get_api()!=device_api::d3d11)return false;
    std::lock_guard lock(mx);
    if(!capture&&!hide)return false;
    auto ctx=reinterpret_cast<ID3D11DeviceContext*>(cmd->get_native());if(!ctx)return false;
    ComPtr<ID3D11PixelShader> ps;ComPtr<ID3D11VertexShader> vs;
    ctx->PSGetShader(ps.GetAddressOf(),nullptr,nullptr);ctx->VSGetShader(vs.GetAddressOf(),nullptr,nullptr);
    Key k{};k.ps=shader_hash(ps.Get());k.vs=shader_hash(vs.Get());
    // Include null pixel shaders and unknown shader hashes; classify by actual OM bindings.
    ComPtr<ID3D11RenderTargetView> rt[8]; ID3D11RenderTargetView* raw[8]{};
    ComPtr<ID3D11DepthStencilView> ds;
    ctx->OMGetRenderTargets(8,raw,ds.GetAddressOf());
    bool color=false;
    for(unsigned i=0;i<8;++i){rt[i].Attach(raw[i]);if(raw[i])color=true;}
    k.pass=color?1u:ds?0u:2u;
    k.depth=reinterpret_cast<uint64_t>(ds.Get());
    if(!vs)return false;
    ++passHits[k.pass];
    ComPtr<ID3D11Buffer> vb,ib;UINT stride=0,offset=0;DXGI_FORMAT fmt{};
    ctx->IAGetVertexBuffers(0,1,vb.GetAddressOf(),&stride,&offset);ctx->IAGetIndexBuffer(ib.GetAddressOf(),&fmt,&offset);
    if(!vb||!ib)return false;
    k.vb=reinterpret_cast<uint64_t>(vb.Get());k.ib=reinterpret_cast<uint64_t>(ib.Get());k.count=n;k.first=first;k.base=base;k.instances=instances;k.firstInstance=firstInstance;
    ++observed;
    auto now=GetTickCount64();
    if(capture&&now>=captureStart&&now<captureEnd){
        auto it=collecting.find(k);if(it!=collecting.end())++it->second;
        else if(collecting.size()<16384)collecting.emplace(k,1);else ++dropped;
    }
    if(!hide)return false;
    if(filter&&k.pass!=unsigned(filter-1))return false;
    bool match=false;
    if(exact){for(int i=drawLo;i<=drawHi&&i<int(members.size());++i)if(i>=0&&k==members[i]){match=true;break;}}
    else{for(int i=groupLo;i<=groupHi&&i<int(groups.size());++i)if(i>=0&&k.ps==groups[i]){match=true;break;}}
    if(match)++suppressed;
    return match; // Cancel matching draw through ReShade, including deferred recording.
}
static void rebuild_members(){
    members.clear();
    if(groups.empty())return;
    for(auto& item:frozen)if(item.key.ps==groups[groupLo])members.push_back(item.key);
    drawLo=0;drawHi=members.empty()?0:int(members.size()-1);
}
static void freeze(){
    frozen.clear();groups.clear();
    for(auto& [k,n]:collecting)frozen.push_back({k,n});
    std::sort(frozen.begin(),frozen.end(),[](auto& a,auto& b){return a.key<b.key;});
    for(auto& i:frozen)if(groups.empty()||groups.back()!=i.key.ps)groups.push_back(i.key.ps);
    groupLo=0;groupHi=groups.empty()?0:int(groups.size()-1);
    rebuild_members();capture=false;hide=false;active=false;
    sprintf_s(status,"Frozen: %zu shader groups, %zu draw keys. Select range before enabling Hide.",groups.size(),frozen.size());
}
static void present(effect_runtime*){if(!active.load())return;std::lock_guard lock(mx);if(capture&&GetTickCount64()>=captureEnd)freeze();}
static void export_selection(){
    wchar_t dir[MAX_PATH]{};auto n=GetModuleFileNameW(nullptr,dir,MAX_PATH);
    if(!n||n>=MAX_PATH)return;auto slash=wcsrchr(dir,L'\\');if(!slash)return;slash[1]=0;
    if(wcslen(dir)+80>=MAX_PATH)return;wcscat_s(dir,L"OdysseyPassIsolation");CreateDirectoryW(dir,nullptr);
    wchar_t path[MAX_PATH]{};swprintf_s(path,L"%ls\\selection.csv",dir);
    FILE* f=nullptr;if(_wfopen_s(&f,path,L"w")||!f){strcpy_s(status,"Export failed");return;}
    fprintf(f,"ps,vs,vb,ib,count,first,base,instances,first_instance,hits,selected,pass,depth_view\n");
    for(auto& item:frozen){auto& k=item.key;bool chosen=false;
        if(exact){for(int i=drawLo;i<=drawHi&&i<int(members.size());++i)if(i>=0&&k==members[i])chosen=true;}
        else{for(int i=groupLo;i<=groupHi&&i<int(groups.size());++i)if(i>=0&&k.ps==groups[i])chosen=true;}
        fprintf(f,"%016llX,%016llX,%llX,%llX,%u,%u,%d,%u,%u,%u,%d,%u,%llX\n",(unsigned long long)k.ps,(unsigned long long)k.vs,(unsigned long long)k.vb,(unsigned long long)k.ib,k.count,k.first,k.base,k.instances,k.firstInstance,item.hits,int(chosen),k.pass,(unsigned long long)k.depth);
    }fclose(f);
    for(auto& [handle,s]:shaders){
        bool chosen=false;
        for(auto& item:frozen){auto& k=item.key;
            if(s.hash!=k.ps&&s.hash!=k.vs)continue;
            if(exact){for(int i=drawLo;i<=drawHi&&i<int(members.size());++i)if(i>=0&&k==members[i])chosen=true;}
            else{for(int i=groupLo;i<=groupHi&&i<int(groups.size());++i)if(i>=0&&k.ps==groups[i])chosen=true;}
            if(chosen)break;
        }
        if(!chosen)continue;
        ID3DBlob* blob=nullptr;
        if(SUCCEEDED(D3DDisassemble(s.code.data(),s.code.size(),0,nullptr,&blob))&&blob){
            swprintf_s(path,L"%ls\\shader_%016llX.asm",dir,(unsigned long long)s.hash);
            if(!_wfopen_s(&f,path,L"wb")&&f){fwrite(blob->GetBufferPointer(),1,blob->GetBufferSize(),f);fclose(f);}blob->Release();
        }
    }
    // Export all geometry pairs, independent of selection, to correlate depth and color.
    swprintf_s(path,L"%ls\\correlation.csv",dir);
    if(!_wfopen_s(&f,path,L"w")&&f){
        fprintf(f,"vb,ib,indices,first,base,instances,first_instance,depth_ps,depth_vs,color_ps,color_vs,depth_view,color_depth_view\n");
        for(auto& a:frozen)if(a.key.pass==0)for(auto& b:frozen)if(b.key.pass==1){
            auto& x=a.key;auto& y=b.key;
            if(std::tie(x.vb,x.ib,x.count,x.first,x.base,x.instances,x.firstInstance)==std::tie(y.vb,y.ib,y.count,y.first,y.base,y.instances,y.firstInstance))
                fprintf(f,"%llX,%llX,%u,%u,%d,%u,%u,%016llX,%016llX,%016llX,%016llX,%llX,%llX\n",(unsigned long long)x.vb,(unsigned long long)x.ib,x.count,x.first,x.base,x.instances,x.firstInstance,(unsigned long long)x.ps,(unsigned long long)x.vs,(unsigned long long)y.ps,(unsigned long long)y.vs,(unsigned long long)x.depth,(unsigned long long)y.depth);
        }fclose(f);
    }
    sprintf_s(status,"Exported selection; observed=%llu suppressed=%llu dropped=%llu",observed,suppressed,dropped);
}
static void overlay(effect_runtime*){
    std::lock_guard lock(mx);
    ImGui::TextUnformatted("Odyssey Pass Isolation v1.8");
    ImGui::TextWrapped("%s",status);
    if(ImGui::Button("Restore all geometry")){hide=false;capture=false;active=false;}
    if(ImGui::Button("Capture scene (3 sec delay + 2 sec)")){
        hide=false;capture=true;active=true;collecting.clear();observed=suppressed=dropped=0;passHits[0]=passHits[1]=passHits[2]=0;
        captureStart=GetTickCount64()+3000;captureEnd=captureStart+2000;strcpy_s(status,"Close overlay and hold position. Capture will freeze automatically.");
    }
    if(!capture&&!groups.empty()){
        if(ImGui::Checkbox("Exact draw keys within one shader group",&exact)){hide=false;active=false;if(exact)groupHi=groupLo;rebuild_members();}
        if(ImGui::SliderInt("First shader group",&groupLo,0,int(groups.size()-1))){groupHi=exact?groupLo:std::max(groupLo,groupHi);rebuild_members();}
        if(!exact){ImGui::SliderInt("Last shader group",&groupHi,groupLo,int(groups.size()-1));}
        ImGui::Text("Shader %d: %016llX",groupLo,(unsigned long long)groups[groupLo]);
        int& lo=exact?drawLo:groupLo;int& hi=exact?drawHi:groupHi;
        if(exact&&!members.empty()){
            ImGui::SliderInt("First draw",&drawLo,0,int(members.size()-1));drawHi=std::max(drawLo,drawHi);
            ImGui::SliderInt("Last draw",&drawHi,drawLo,int(members.size()-1));
            auto& k=members[drawLo];ImGui::Text("Draw %d: indices %u first %u base %d",drawLo,k.count,k.first,k.base);
        }
        if(ImGui::Button("Select lower half")){hi=lo+(hi-lo)/2;if(!exact)rebuild_members();}
        ImGui::SameLine();
        if(ImGui::Button("Select upper half")){if(lo<hi)lo=lo+(hi-lo)/2+1;if(!exact)rebuild_members();}
        if(ImGui::Button("Reset range")){lo=0;hi=exact?int(members.size())-1:int(groups.size())-1;if(!exact)rebuild_members();}
        const char* filters[]={"All passes","Depth only (no RTV)","Color target bound","Neither target"};
        if(ImGui::Combo("Hide pass filter",&filter,filters,4)){hide=false;active=false;}
        if(ImGui::Checkbox("Hide selected geometry",&hide))active=hide;
        if(ImGui::Button("Export selection"))export_selection();
        if(ImGui::Button("Export all passes")){exact=false;groupLo=0;groupHi=int(groups.size())-1;hide=false;active=false;rebuild_members();export_selection();}
    }
    ImGui::Text("Depth %llu | Color %llu | Other %llu",passHits[0],passHits[1],passHits[2]);
    ImGui::Text("Observed %llu | suppressed %llu | dropped %llu",observed,suppressed,dropped);
    ImGui::TextDisabled("Changes affect newly recorded draws. Restore and restart if geometry stays hidden.");
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){
        wchar_t path[MAX_PATH]{};GetModuleFileNameW(nullptr,path,MAX_PATH);auto name=wcsrchr(path,L'\\');if(!name||_wcsicmp(name+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE;
        reshade::register_event<reshade::addon_event::init_pipeline>(init_pipeline);
        reshade::register_event<reshade::addon_event::destroy_pipeline>(destroy_pipeline);
        reshade::register_event<reshade::addon_event::draw_indexed>(indexed);
        reshade::register_event<reshade::addon_event::reshade_present>(present);
        reshade::register_overlay("Odyssey Pass Isolation",overlay);
    }else if(reason==DLL_PROCESS_DETACH&&!reserved){active=false;reshade::unregister_addon(self);}
    return TRUE;
}
