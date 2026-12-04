package app

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type App struct {
	cfg Config
	store *Store
	jwtKey []byte
}

func New(cfg Config) (*App,error) {
	if cfg.DatabaseURL=="" { return nil,fmt.Errorf("S5M_DATABASE_URL must be configured") }
	if len(cfg.JWTSecret)<32 { return nil,fmt.Errorf("S5M_JWT_SECRET must contain at least 32 characters") }
	st,err:=OpenStore(cfg.DatabaseURL)
	if err!=nil{return nil,err}
	a:=&App{cfg:cfg,store:st,jwtKey:[]byte(cfg.JWTSecret)}
	if err:=a.ensureAdmin();err!=nil{st.Close();return nil,err}
	return a,nil
}

func (a *App) Close() error { return a.store.Close() }

func (a *App) ensureAdmin() error {
	n,err:=a.store.CountUsers()
	if err!=nil{return fmt.Errorf("count users: %w",err)}
	if n>0{return nil}
	if a.cfg.AdminPass=="" { return fmt.Errorf("S5M_ADMIN_PASSWORD is required when initializing the first administrator") }
	h,err:=bcrypt.GenerateFromPassword([]byte(a.cfg.AdminPass),bcrypt.DefaultCost)
	if err!=nil{return fmt.Errorf("hash initial administrator password: %w",err)}
	if err:=a.store.CreateUser(a.cfg.AdminUser,string(h),"admin");err!=nil{return fmt.Errorf("create initial administrator: %w",err)}
	return nil
}

func (a *App) Router(static fs.FS) http.Handler {
	mux:=http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health",func(w http.ResponseWriter,r *http.Request){
		ctx,cancel:=context.WithTimeout(r.Context(),2*time.Second);defer cancel()
		if err:=a.store.Ping(ctx);err!=nil{writeJSON(w,http.StatusServiceUnavailable,map[string]string{"status":"degraded","database":"unavailable"});return}
		writeJSON(w,http.StatusOK,map[string]string{"status":"ok","database":"ok"})
	})
	mux.HandleFunc("POST /api/v1/auth/login",a.handleLogin)
	mux.HandleFunc("GET /api/v1/subscribe",a.handleSubscribe)
	mux.HandleFunc("GET /api/v1/backup",a.handleDownloadBackup)

	authed:=map[string]http.HandlerFunc{
		"GET /api/v1/auth/me":a.handleMe,
		"PUT /api/v1/auth/password":a.handlePassword,
		"GET /api/v1/settings":a.handleGetSettings,
		"PUT /api/v1/settings":a.handleUpdateSettings,
		"GET /api/v1/proxies":a.handleListProxies,
		"POST /api/v1/proxies":a.handleCreateProxy,
		"POST /api/v1/proxies/import":a.handleImportProxies,
		"PUT /api/v1/proxies/{id}":a.handleUpdateProxy,
		"DELETE /api/v1/proxies/{id}":a.handleDeleteProxy,
		"GET /api/v1/config/preview":a.handlePreview,
		"POST /api/v1/config/publish":a.handlePublish,
		"GET /api/v1/config/versions":a.handleVersions,
		"POST /api/v1/config/rollback":a.handleRollback,
		"GET /api/v1/monitor/overview":a.handleOverview,
		"GET /api/v1/monitor/traffic":a.handleMonitorTraffic,
		"POST /api/v1/mihomo/update":a.handleUpdateMihomo,
		"GET /api/v1/logs":a.handleGetLogs,
		"POST /api/v1/restore":a.handleRestoreBackup,
	}
	for pat,h:=range authed{mux.HandleFunc(pat,a.auth(h))}
	mux.Handle("/",http.FileServer(http.FS(static)))
	return withRecover(mux)
}

type statusResponseWriter struct { http.ResponseWriter; status int }
func(w *statusResponseWriter)WriteHeader(status int){w.status=status;w.ResponseWriter.WriteHeader(status)}

func withRecover(next http.Handler)http.Handler{
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		defer func(){if e:=recover();e!=nil{slog.Error("系统发生 Panic 崩溃","error",e,"path",r.URL.Path);writeErr(w,500,"服务器内部错误")}}()
		sw:=&statusResponseWriter{ResponseWriter:w,status:http.StatusOK}
		next.ServeHTTP(sw,r)
		if sw.status>=400{slog.Warn("HTTP 请求异常","method",r.Method,"path",r.URL.Path,"status",sw.status,"ip",r.RemoteAddr)}
	})
}
