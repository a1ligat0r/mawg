package web

import (
 "context"
 "encoding/base64"
 "encoding/json"
 "fmt"
 "io"
 "net/http"
 "net/url"
 "os"
 "path/filepath"
 "strings"
 "time"

 "mawg/internal/agh"
 "mawg/internal/sniq"
)

func (s *Server) aghPaths() agh.Paths { return agh.PathsFor(s.backend.Name()) }
func (s *Server) aghClient() *sniq.Client { _,url,_:=s.store.AghSettings(); return sniq.New(url,"") }
func aghMarkerVersion(p agh.Paths)string{b,e:=os.ReadFile(filepath.Join(p.MarkerDir,".installed-by-mawg"));if e!=nil{return ""};var m map[string]string;if json.Unmarshal(b,&m)!=nil{return ""};return m["version"]}
func (s *Server) waitAghHealth(timeout time.Duration)bool{c:=s.aghClient();deadline:=time.Now().Add(timeout);for time.Now().Before(deadline){if c.Healthz(context.Background()){return true};time.Sleep(500*time.Millisecond)};return false}

// probeAdGuardHome checks the upstream AdGuard Home API separately from the local collector.
func (s *Server) probeAdGuardHome(ctx context.Context) (string, string) {
 _, _, auth := s.store.AghSettings()
 baseURL := strings.TrimRight(strings.TrimSpace(s.store.AghSourceURL()), "/")
 req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/control/status", nil)
 if err != nil { return "disconnected", "Некорректный адрес AdGuard Home" }
 if auth != "" {
  raw, decodeErr := base64.StdEncoding.DecodeString(auth)
  if decodeErr != nil { return "error", "Не удалось прочитать сохранённые данные авторизации" }
  req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString(raw))
 }
 client := &http.Client{Timeout: 5*time.Second}
 resp, err := client.Do(req)
 if err != nil { return "disconnected", "Не удалось связаться с AdGuard Home: "+err.Error() }
 defer resp.Body.Close()
 _, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
 switch resp.StatusCode {
 case http.StatusOK:
  return "connected", ""
 case http.StatusUnauthorized, http.StatusForbidden:
  return "error", "Неверные логин/пароль AdGuard Home (HTTP "+fmt.Sprint(resp.StatusCode)+")"
 default:
  return "error", "AdGuard Home ответил HTTP "+fmt.Sprint(resp.StatusCode)
 }
}

type aghConnectionView struct {
 State string `json:"state"`
 Detail string `json:"detail,omitempty"`
}

// checkAghConnection checks the AdGuard Home control API independently
// from the local collector health endpoint.
func checkAghConnection(rawURL, auth string) aghConnectionView {
 if strings.TrimSpace(rawURL)=="" {
  return aghConnectionView{State:"unconfigured",Detail:"Не указан адрес AdGuard Home."}
 }
 u,err:=url.Parse(strings.TrimSpace(rawURL))
 if err!=nil || (u.Scheme!="http" && u.Scheme!="https") || u.Host=="" {
  return aghConnectionView{State:"config_error",Detail:"Некорректный адрес AdGuard Home."}
 }
 u.Path="/control/status"
 u.RawPath=""
 u.RawQuery=""
 u.Fragment=""
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second)
 defer cancel()
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,u.String(),nil)
 if err!=nil { return aghConnectionView{State:"config_error",Detail:"Не удалось сформировать запрос к AdGuard Home."} }
 if auth!="" { req.Header.Set("Authorization","Basic "+auth) }
 resp,err:=(&http.Client{Timeout:4*time.Second}).Do(req)
 if err!=nil {
  return aghConnectionView{State:"unreachable",Detail:"AdGuard Home недоступен: проверьте адрес, порт и доступность сервиса."}
 }
 defer resp.Body.Close()
 if resp.StatusCode==http.StatusUnauthorized || resp.StatusCode==http.StatusForbidden {
  return aghConnectionView{State:"auth_error",Detail:"AdGuard Home отклонил авторизацию: проверьте логин и пароль."}
 }
 if resp.StatusCode<200 || resp.StatusCode>=300 {
  return aghConnectionView{State:"api_error",Detail:fmt.Sprintf("AdGuard Home вернул HTTP %d при проверке API.",resp.StatusCode)}
 }
 return aghConnectionView{State:"connected"}
}

func (s *Server) getAghStatus(w http.ResponseWriter,r *http.Request){
 p:=s.aghPaths();enabled,collectorURL,auth:=s.store.AghSettings(); sourceURL:=s.store.AghSourceURL()
 authUsername:="";if raw,e:=base64.StdEncoding.DecodeString(auth);e==nil{if i:=strings.IndexByte(string(raw),':');i>=0{authUsername=string(raw[:i])}}
 out:=map[string]any{"installed":agh.Installed(p),"managed":agh.ManagedByMawg(p),"enabled":enabled,"url":collectorURL,"aghUrl":sourceURL,"authConfigured":auth!="","authUsername":authUsername,"arch":aghAssetArch()}
 out["connection"]=checkAghConnection(sourceURL,auth)
 connection, connectionError := s.probeAdGuardHome(r.Context())
 out["aghConnection"] = connection
 if connectionError != "" { out["aghConnectionError"] = connectionError }
 c:=s.aghClient();healthy:=c.Healthz(r.Context());out["healthy"]=healthy
 version:=aghMarkerVersion(p)
 if healthy {if v,e:=c.Version(r.Context());e==nil&&v!=""{version=v};if st,e:=c.Stats(r.Context());e==nil{out["stats"]=st}}
 out["version"]=version;if agh.Installed(p){out["running"]=healthy}
 if s.engine!=nil{st:=s.engine.AghStatus();out["learned"]=map[string]any{"groups":st.Groups,"total":st.Total};out["manuallyStopped"]=st.ManuallyStopped;if st.LastError!=""{out["lastError"]=st.LastError};if st.LastOK!=""{out["lastOk"]=st.LastOK}}
 writeJSON(w,http.StatusOK,out)
}
func aghAssetArch()string{a,_,e:=agh.DetectArch();if e!=nil{return ""};return agh.AssetArch(a)}
func (s *Server) getAghReleases(w http.ResponseWriter,r *http.Request){
 ctx,cancel:=context.WithTimeout(r.Context(),20*time.Second);defer cancel()
 rel,e:=agh.LatestReleaseFn(ctx);if e!=nil{writeErr(w,e);return};arch,detail,e:=agh.DetectArch();if e!=nil{writeErr(w,e);return}
 asset,ok:=rel.Asset(arch);out:=map[string]any{"tag":rel.Tag,"arch":arch,"archDetail":detail,"asset":nil,"current":aghMarkerVersion(s.aghPaths())}
 if ok{out["asset"]=asset;b,_:=os.ReadFile(filepath.Join(s.aghPaths().MarkerDir,".installed-by-mawg"));var m map[string]string;_ = json.Unmarshal(b,&m);out["updateAvailable"]=agh.Installed(s.aghPaths()) && m["tag"]!=asset.Name}
 writeJSON(w,http.StatusOK,out)
}
func (s *Server) putAghSettings(w http.ResponseWriter,r *http.Request){
 var req struct{Enabled bool `json:"enabled"`;CollectorURL string `json:"collectorUrl"`;AGHURL string `json:"aghUrl"`;Username string `json:"username"`;Password *string `json:"password"`}
 if e:=json.NewDecoder(r.Body).Decode(&req);e!=nil{writeErr(w,fmt.Errorf("кривой запрос"));return}
 _,_,oldAuth:=s.store.AghSettings();auth:=oldAuth
 if req.Password!=nil { if *req.Password=="" {auth=""} else {user:=req.Username;if user==""&&oldAuth!=""{if raw,e:=base64.StdEncoding.DecodeString(oldAuth);e==nil{if i:=strings.IndexByte(string(raw),':');i>=0{user=string(raw[:i])}}};if user==""{writeErr(w,fmt.Errorf("укажите логин AdGuard Home"));return};auth=base64.StdEncoding.EncodeToString([]byte(user+":"+*req.Password))} }
 if req.CollectorURL==""{req.CollectorURL="http://127.0.0.1:8097"};if req.AGHURL==""{req.AGHURL="http://192.168.1.2:3000"}
 if e:=s.store.SetAghSettings(req.Enabled,req.CollectorURL,req.AGHURL,auth);e!=nil{writeErr(w,e);return}
 p:=s.aghPaths()
 if agh.Installed(p) && (req.Password!=nil || req.AGHURL!="" || req.CollectorURL!="") {if e:=agh.WriteAGHConfig(p,req.AGHURL,auth);e!=nil{writeErr(w,fmt.Errorf("настройки сохранены в MAWG, но конфиг коллектора не записан: %w",e));return};if (s.engine==nil || !s.engine.AghManuallyStopped()) {if e:=agh.Service(p,"restart",nil);e!=nil{writeErr(w,fmt.Errorf("конфиг сохранён, но рестарт коллектора не удался: %w",e));return}}}
 msg:="выключен";if req.Enabled{msg="включён"};s.store.LogEvent("agh","settings","сбор DNS-ответов AGH "+msg)
 writeJSON(w,http.StatusOK,map[string]any{"enabled":req.Enabled,"url":req.CollectorURL,"aghUrl":req.AGHURL,"authConfigured":auth!=""})
}
func (s *Server) postAghInstall(w http.ResponseWriter,r *http.Request){
 ctx,cancel:=context.WithTimeout(r.Context(),290*time.Second);defer cancel()
 rel,e:=agh.LatestReleaseFn(ctx);if e!=nil{writeErr(w,e);return};arch,_,e:=agh.DetectArch();if e!=nil{writeErr(w,e);return};asset,ok:=rel.Asset(arch);if !ok{writeErr(w,fmt.Errorf("в релизе %s нет архива для архитектуры %s",rel.Tag,arch));return}
 _,_,auth:=s.store.AghSettings();sourceURL:=s.store.AghSourceURL();res,e:=agh.Install(ctx,agh.InstallOptions{Paths:s.aghPaths(),Asset:asset,AghURL:sourceURL,AghAuth:auth});if e!=nil{writeJSON(w,200,map[string]any{"ok":false,"error":e.Error(),"output":res.Log});return}
 if !s.waitAghHealth(15*time.Second){writeJSON(w,200,map[string]any{"ok":false,"error":"коллектор не поднялся за 15 секунд; проверьте системный журнал и конфиг"});return}
 s.sysCache.reset();s.store.LogEvent("agh","install","установлен "+res.Version+" ("+asset.Name+")");writeJSON(w,200,map[string]any{"ok":true,"version":res.Version,"output":res.Log})
}
func (s *Server) postAghUpload(w http.ResponseWriter,r *http.Request){
 if e:=r.ParseMultipartForm(64<<20);e!=nil{writeErr(w,fmt.Errorf("архив не принят: %v",e));return};f,h,e:=r.FormFile("file");if e!=nil{writeErr(w,fmt.Errorf("файл не найден"));return};defer f.Close()
 data,e:=io.ReadAll(io.LimitReader(f,64<<20));if e!=nil{writeErr(w,e);return};_,_,auth:=s.store.AghSettings();sourceURL:=s.store.AghSourceURL()
 res,e:=agh.Install(r.Context(),agh.InstallOptions{Paths:s.aghPaths(),Asset:agh.ReleaseAsset{Name:h.Filename},Archive:data,AghURL:sourceURL,AghAuth:auth});if e!=nil{writeJSON(w,200,map[string]any{"ok":false,"error":e.Error(),"output":res.Log});return}
 if !s.waitAghHealth(15*time.Second){writeJSON(w,200,map[string]any{"ok":false,"error":"коллектор не поднялся за 15 секунд"});return}
 s.sysCache.reset();s.store.LogEvent("agh","install","установлен из архива "+h.Filename+" ("+res.Version+")");writeJSON(w,200,map[string]any{"ok":true,"version":res.Version,"output":res.Log})
}
func (s *Server) postAghPower(w http.ResponseWriter,r *http.Request){
 var req struct{Action string `json:"action"`};if e:=json.NewDecoder(r.Body).Decode(&req);e!=nil||req.Action==""{writeErr(w,fmt.Errorf("нужно действие start|stop|restart|uninstall"));return}
 p:=s.aghPaths();if !agh.Installed(p)&&req.Action!="uninstall"{writeErr(w,fmt.Errorf("коллектор AGH не установлен"));return}
 switch req.Action{case "start","restart":if e:=agh.Service(p,req.Action,nil);e!=nil{writeErr(w,e);return};if !s.waitAghHealth(15*time.Second){writeErr(w,fmt.Errorf("коллектор не поднялся за 15 секунд"));return};if s.engine!=nil{s.engine.AghManualStart()}
 case "stop":if s.engine!=nil{s.engine.AghManualStop()};if e:=agh.Service(p,"stop",nil);e!=nil{if s.engine!=nil{s.engine.AghManualStart()};writeErr(w,e);return}
 case "uninstall":if e:=agh.Uninstall(p,nil);e!=nil{writeErr(w,e);return};if s.engine!=nil{s.engine.AghTeardown()}
 default:writeErr(w,fmt.Errorf("неизвестное действие %q",req.Action));return}
 s.sysCache.reset();s.store.LogEvent("agh","power","действие "+req.Action);writeJSON(w,200,map[string]any{"ok":true})
}
