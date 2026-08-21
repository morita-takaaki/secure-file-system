package main

import (
	"context"
	"database/sql"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"
)

type App struct {
	db       *sql.DB
	tpl      *template.Template
	sessions map[string]Session
	mu       sync.Mutex
	s3       *s3.Client
}
type Session struct {
	UserID         int
	Username, Role string
	Expires        time.Time
}
type FileRow struct {
	ID              int
	Filename, S3Key string
	OwnerID         int
	RequiredRole    string
}
type PageData struct {
	Title, Username, Role, Error, Message, AuthzMode string
	Files                                            []FileRow
	File                                             *FileRow
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func (a *App) audit(event, user, detail string) {
	f, e := os.OpenFile("audit.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if e != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %-18s user=%s %s\n", time.Now().Format(time.RFC3339), event, user, detail)
}
func (a *App) session(r *http.Request) (Session, bool) {
	c, e := r.Cookie("session_id")
	if e != nil {
		return Session{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok || time.Now().After(s.Expires) {
		return Session{}, false
	}
	return s, true
}
func (a *App) requireLogin(w http.ResponseWriter, r *http.Request) (Session, bool) {
	s, ok := a.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return s, false
	}
	return s, true
}
func randomID() string { return fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid()) }
func (a *App) render(w http.ResponseWriter, name string, d PageData) {
	if e := a.tpl.ExecuteTemplate(w, name, d); e != nil {
		http.Error(w, e.Error(), 500)
	}
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		a.render(w, "login.html", PageData{Title: "ログイン"})
		return
	}
	user, pass := r.FormValue("username"), r.FormValue("password")
	var id int
	var hash, role string
	e := a.db.QueryRow("SELECT id,password_hash,role FROM users WHERE username=?", user).Scan(&id, &hash, &role)
	if e != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(pass)) != nil {
		a.audit("LOGIN_FAILED", user, "ip="+r.RemoteAddr)
		a.render(w, "login.html", PageData{Title: "ログイン", Error: "ユーザーIDまたはパスワードが違います"})
		return
	}
	sid := randomID()
	a.mu.Lock()
	a.sessions[sid] = Session{id, user, role, time.Now().Add(2 * time.Hour)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "session_id", Value: sid, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: env("COOKIE_SECURE", "false") == "true"})
	a.audit("LOGIN_SUCCESS", user, "ip="+r.RemoteAddr)
	http.Redirect(w, r, "/files", http.StatusSeeOther)
}
func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if s, ok := a.session(r); ok {
		a.audit("LOGOUT", s.Username, "")
	}
	if c, e := r.Cookie("session_id"); e == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "session_id", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", 303)
}
func (a *App) files(w http.ResponseWriter, r *http.Request) {
	s, ok := a.requireLogin(w, r)
	if !ok {
		return
	}
	rows, e := a.db.Query("SELECT id,filename,s3_key,owner_id,required_role FROM files ORDER BY id")
	if e != nil {
		http.Error(w, e.Error(), 500)
		return
	}
	defer rows.Close()
	var fs []FileRow
	for rows.Next() {
		var f FileRow
		rows.Scan(&f.ID, &f.Filename, &f.S3Key, &f.OwnerID, &f.RequiredRole)
		fs = append(fs, f)
	}
	a.render(w, "files.html", PageData{Title: "ファイル一覧", Username: s.Username, Role: s.Role, Files: fs, AuthzMode: env("AUTHZ_MODE", "good")})
}
func (a *App) getFile(id int) (FileRow, error) {
	var f FileRow
	e := a.db.QueryRow("SELECT id,filename,s3_key,owner_id,required_role FROM files WHERE id=?", id).Scan(&f.ID, &f.Filename, &f.S3Key, &f.OwnerID, &f.RequiredRole)
	return f, e
}
func allowed(s Session, f FileRow) bool {
	return s.Role == "admin" || (f.RequiredRole != "admin" && f.OwnerID == s.UserID)
}
func (a *App) fileDetail(w http.ResponseWriter, r *http.Request) {
	s, ok := a.requireLogin(w, r)
	if !ok {
		return
	}
	id, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/files/"))
	f, e := a.getFile(id)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	if env("AUTHZ_MODE", "good") == "good" && !allowed(s, f) {
		a.audit("ACCESS_DENIED", s.Username, fmt.Sprintf("file=%d", id))
		http.Error(w, "403 Forbidden: このファイルを閲覧する権限がありません", 403)
		return
	}
	a.audit("FILE_VIEW", s.Username, fmt.Sprintf("file=%d", id))
	a.render(w, "file.html", PageData{Title: "ファイル情報", Username: s.Username, Role: s.Role, File: &f, AuthzMode: env("AUTHZ_MODE", "good")})
}
func (a *App) download(w http.ResponseWriter, r *http.Request) {
	s, ok := a.requireLogin(w, r)
	if !ok {
		return
	}
	id, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/download/"))
	f, e := a.getFile(id)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	if env("AUTHZ_MODE", "good") == "good" && !allowed(s, f) {
		a.audit("ACCESS_DENIED", s.Username, fmt.Sprintf("download_file=%d", id))
		http.Error(w, "403 Forbidden", 403)
		return
	}
	bucket := env("S3_BUCKET", "")
	if bucket == "" { // 教材確認用ローカルフォールバック
		p := filepath.Join("sample-files", filepath.Base(f.S3Key))
		in, e := os.Open(p)
		if e != nil {
			http.Error(w, "S3_BUCKET未設定。sample-filesにも対象がありません", 500)
			return
		}
		defer in.Close()
		w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", filepath.Base(f.S3Key)))
		io.Copy(w, in)
	} else {
		out, e := a.s3.GetObject(r.Context(), &s3.GetObjectInput{Bucket: &bucket, Key: &f.S3Key})
		if e != nil {
			http.Error(w, "S3から取得できません: "+e.Error(), 500)
			return
		}
		defer out.Body.Close()
		w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", filepath.Base(f.S3Key)))
		io.Copy(w, out.Body)
	}
	a.audit("FILE_DOWNLOAD", s.Username, fmt.Sprintf("file=%d", id))
}
func (a *App) admin(w http.ResponseWriter, r *http.Request) {
	s, ok := a.requireLogin(w, r)
	if !ok {
		return
	}
	if s.Role != "admin" {
		a.audit("ADMIN_DENIED", s.Username, "")
		http.Error(w, "403 Forbidden", 403)
		return
	}
	a.render(w, "admin.html", PageData{Title: "管理者画面", Username: s.Username, Role: s.Role})
}
func main() {
	db, e := sql.Open("sqlite3", "database.db")
	if e != nil {
		log.Fatal(e)
	}
	defer db.Close()
	tpl := template.Must(template.ParseGlob("templates/*.html"))
	cfg, e := config.LoadDefaultConfig(context.Background())
	if e != nil {
		log.Fatal(e)
	}
	a := &App{db: db, tpl: tpl, sessions: map[string]Session{}, s3: s3.NewFromConfig(cfg)}
	http.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))
	http.HandleFunc("/login", a.login)
	http.HandleFunc("/logout", a.logout)
	http.HandleFunc("/files", a.files)
	http.HandleFunc("/files/", a.fileDetail)
	http.HandleFunc("/download/", a.download)
	http.HandleFunc("/admin", a.admin)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/files", 303) })
	addr := env("APP_ADDR", ":8080")
	log.Printf("start %s AUTHZ_MODE=%s S3_BUCKET=%s", addr, env("AUTHZ_MODE", "good"), env("S3_BUCKET", "(local fallback)"))
	log.Fatal(http.ListenAndServe(addr, nil))
}
