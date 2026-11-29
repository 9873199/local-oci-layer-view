package contract
import (
 "archive/tar"
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "testing"
 "github.com/anchore/syft/syft/oci"
)
type entry struct{name,body string;kind byte;link string}
func file(name,body string)entry{return entry{name:name,body:body,kind:tar.TypeReg}}
func blob(t *testing.T,root string,data []byte,media string)map[string]any{t.Helper();h:=sha256.Sum256(data);hash:=hex.EncodeToString(h[:]);p:=filepath.Join(root,"blobs","sha256");if err:=os.MkdirAll(p,0755);err!=nil{t.Fatal(err)};if err:=os.WriteFile(filepath.Join(p,hash),data,0600);err!=nil{t.Fatal(err)};return map[string]any{"mediaType":media,"digest":"sha256:"+hash,"size":len(data)}}
func encoded(t *testing.T,v any)[]byte{t.Helper();b,e:=json.Marshal(v);if e!=nil{t.Fatal(e)};return b}
func layout(t *testing.T,layers ...[]entry)string{
 t.Helper();root:=t.TempDir();var descriptors []map[string]any;var diffs []any
 for _,entries:=range layers{var buf bytes.Buffer;w:=tar.NewWriter(&buf);for _,e:=range entries{h:=&tar.Header{Name:e.name,Typeflag:e.kind,Linkname:e.link,Mode:0644,Size:int64(len(e.body))};if e.kind!=tar.TypeReg{h.Size=0};if err:=w.WriteHeader(h);err!=nil{t.Fatal(err)};if h.Size>0{if _,err:=w.Write([]byte(e.body));err!=nil{t.Fatal(err)}}};if err:=w.Close();err!=nil{t.Fatal(err)};d:=blob(t,root,buf.Bytes(),"application/vnd.oci.image.layer.v1.tar");descriptors=append(descriptors,d);diffs=append(diffs,d["digest"])}
 config:=blob(t,root,encoded(t,map[string]any{"architecture":"amd64","os":"linux","rootfs":map[string]any{"type":"layers","diff_ids":diffs}}),"application/vnd.oci.image.config.v1+json")
 manifest:=blob(t,root,encoded(t,map[string]any{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":config,"layers":descriptors}),"application/vnd.oci.image.manifest.v1+json")
 manifest["platform"]=map[string]any{"architecture":"amd64","os":"linux"}
 if err:=os.WriteFile(filepath.Join(root,"index.json"),encoded(t,map[string]any{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]any{manifest}}),0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(root,"oci-layout"),[]byte(`{"imageLayoutVersion":"1.0.0"}`),0600);err!=nil{t.Fatal(err)};return root
}
func open(t *testing.T,layers ...[]entry)*oci.View{t.Helper();v,err:=oci.Open(layout(t,layers...));if err!=nil{if v!=nil{_ = v.Close()};t.Fatal(err)};t.Cleanup(func(){if err:=v.Close();err!=nil{t.Error(err)}});return v}
func read(t *testing.T,v *oci.View,path string)string{t.Helper();data,err:=v.ReadFile(path);if err!=nil{t.Fatal(err)};return string(data)}
func TestUpperFileOverridesLower(t *testing.T){v:=open(t,[]entry{file("etc/config","old")},[]entry{file("etc/config","new")});if read(t,v,"/etc/config")!="new"{t.Fatal("upper layer not applied")}}
func TestWhiteoutDeletesLowerMember(t *testing.T){v:=open(t,[]entry{file("etc/config","old")},[]entry{file("etc/.wh.config","")});if _,err:=v.ReadFile("/etc/config");!errors.Is(err,oci.ErrPathNotFound){t.Fatal("whiteout failed")}}
func TestWhiteoutBeforeRecreationPreservesUpper(t *testing.T){v:=open(t,[]entry{file("etc/config","old")},[]entry{file("etc/.wh.config",""),file("etc/config","new")});if read(t,v,"/etc/config")!="new"{t.Fatal("upper recreation missing")}}
func TestWhiteoutOrderingDoesNotDeleteSameLayerFile(t *testing.T){
 lower:=[]entry{file("etc/config","old")};early:=open(t,lower,[]entry{file("etc/.wh.config",""),file("etc/config","new")});late:=open(t,lower,[]entry{file("etc/config","new"),file("etc/.wh.config","")})
 a,ae:=early.ReadFile("/etc/config");b,be:=late.ReadFile("/etc/config");out:=map[string]any{"whiteout_first":string(a),"whiteout_last":string(b),"whiteout_first_error":nil,"whiteout_last_error":nil,"late_visible_paths":late.VisiblePaths()};if ae!=nil{out["whiteout_first_error"]=ae.Error()};if be!=nil{out["whiteout_last_error"]=be.Error()};if err:=os.WriteFile("ordering-result.json",encoded(t,out),0600);err!=nil{t.Fatal(err)}
 if ae!=nil||be!=nil||string(a)!="new"||string(b)!="new"{t.Fatalf("ordinary whiteout applies only to lower layers; first=%q/%v last=%q/%v",a,ae,b,be)}
}
func TestOpaqueMarkerPreservesSameLayerChildren(t *testing.T){v:=open(t,[]entry{file("data/old","old")},[]entry{file("data/new","new"),file("data/.wh..wh..opq","")});if read(t,v,"/data/new")!="new"{t.Fatal("new child hidden")};if _,err:=v.ReadFile("/data/old");!errors.Is(err,oci.ErrPathNotFound){t.Fatal("old child visible")}}
func TestDirectoryReplacesFile(t *testing.T){v:=open(t,[]entry{file("node","old-file")},[]entry{file("node/child","new-child")});if read(t,v,"/node/child")!="new-child"{t.Fatal("directory replacement failed")}}
func TestPathsAreResolvedInVirtualRoot(t *testing.T){v:=open(t,[]entry{file("../../virtual-only","test")});if read(t,v,"/virtual-only")!="test"{t.Fatal("virtual path differs")}}
func TestUnresolvedLinkIsNotDeletion(t *testing.T){v:=open(t,[]entry{{name:"missing-link",kind:tar.TypeSymlink,link:"absent"}});record,ok:=v.File("/missing-link");if !ok||record.Status!=oci.StatusUnresolvedLink{t.Fatal("unresolved link lost")}}
func TestProvenanceUsesVisibleContentDigest(t *testing.T){v:=open(t,[]entry{file("etc/config","old")},[]entry{file("etc/config","new")});r,ok:=v.File("/etc/config");h:=sha256.Sum256([]byte("new"));if !ok||r.LayerIndex!=1||r.ContentDigest!="sha256:"+hex.EncodeToString(h[:])||r.ImageDigest==""||r.LayerDigest==""{t.Fatalf("bad provenance: %+v",r)}}
