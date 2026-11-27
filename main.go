package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed web
var embeddedWeb embed.FS

const (
	sessionCookieName = "kf_qr_session"
	sessionDuration   = 30 * 24 * time.Hour
)

type User struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Email        string `json:"email"`
	PasswordHash string `json:"passwordHash"`
	Role         string `json:"role"` // superadmin | user
	Active       bool   `json:"active"`
	CreatedAt    string `json:"createdAt"`
}

type PublicUser struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	Role      string `json:"role"`
	Active    bool   `json:"active"`
	CreatedAt string `json:"createdAt"`
	QRCount   int    `json:"qrCount,omitempty"`
}

type QRCodeItem struct {
	ID             string `json:"id"`
	OwnerID        string `json:"ownerId"`
	Title          string `json:"title"`
	DestinationURL string `json:"destinationUrl"`
	Category       string `json:"category"`
	DriveMode      string `json:"driveMode"` // modal | download | preview
	Domain         string `json:"domain"`
	Slug           string `json:"slug"`
	EncodeMode     string `json:"encodeMode"`
	FgColor        string `json:"fgColor"`
	BgColor        string `json:"bgColor"`
	ModuleStyle    string `json:"moduleStyle"`
	EyeStyle       string `json:"eyeStyle"`
	ECLevel        string `json:"ecLevel"`
	QuietZone      int    `json:"quietZone"`
	Frame          string `json:"frame"`
	FrameText      string `json:"frameText"`
	LogoDataURL    string `json:"logoDataUrl"`
	Active         bool   `json:"active"`
	CreatedAt      string `json:"createdAt"`
}

type ScanLog struct {
	ID          string `json:"id"`
	QRID        string `json:"qrId"`
	Timestamp   string `json:"timestamp"`
	Device      string `json:"device"`
	OS          string `json:"os"`
	Browser     string `json:"browser"`
	Action      string `json:"action"` // redirect | drive_view | drive_download
	VisitorHash string `json:"visitorHash"`
}

type StoreData struct {
	SessionSecret string       `json:"sessionSecret"`
	Users         []User       `json:"users"`
	Items         []QRCodeItem `json:"items"`
	Logs          []ScanLog    `json:"logs"`
}

type Store struct {
	mu   sync.RWMutex
	path string
	data StoreData
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashPassword(password string) string {
	salt := randomHex(16)
	h := stretchHash(salt, password)
	return salt + "$" + h
}

func stretchHash(salt, password string) string {
	cur := sha256.Sum256([]byte(salt + ":" + password))
	for i := 0; i < 12000; i++ {
		cur = sha256.Sum256(append(cur[:], []byte(salt)...))
	}
	return hex.EncodeToString(cur[:])
}

func verifyPassword(stored, candidate string) bool {
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 {
		return false
	}
	expected := stretchHash(parts[0], candidate)
	return subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expected)) == 1
}

func NewStore(path, adminUser, adminPass string) *Store {
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	s := &Store{
		path: path,
		data: StoreData{
			Users: []User{},
			Items: []QRCodeItem{},
			Logs:  []ScanLog{},
		},
	}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &s.data)
	}
	dirty := false
	if s.data.SessionSecret == "" {
		s.data.SessionSecret = randomHex(32)
		dirty = true
	}
	if adminUser != "" && adminPass != "" {
		email := strings.ToLower(strings.TrimSpace(adminUser))
		var adminID string
		found := false
		for i := range s.data.Users {
			if strings.EqualFold(s.data.Users[i].Email, email) || s.data.Users[i].Role == "superadmin" {
				s.data.Users[i].Email = email
				s.data.Users[i].Role = "superadmin"
				s.data.Users[i].Active = true
				if !verifyPassword(s.data.Users[i].PasswordHash, adminPass) {
					s.data.Users[i].PasswordHash = hashPassword(adminPass)
					dirty = true
				}
				adminID = s.data.Users[i].ID
				found = true
				break
			}
		}
		if !found {
			adminID = "usr_superadmin"
			s.data.Users = append([]User{{
				ID:           adminID,
				Name:         "Superadmin",
				Email:        email,
				PasswordHash: hashPassword(adminPass),
				Role:         "superadmin",
				Active:       true,
				CreatedAt:    time.Now().UTC().Format(time.RFC3339),
			}}, s.data.Users...)
			dirty = true
		}
		// Migrate legacy QR items without OwnerID to superadmin
		for i := range s.data.Items {
			if s.data.Items[i].OwnerID == "" {
				s.data.Items[i].OwnerID = adminID
				dirty = true
			}
		}
	}
	if dirty {
		_ = s.saveLocked()
	}
	return s
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) signSession(userID string, exp int64) string {
	payload := fmt.Sprintf("%s|%d", userID, exp)
	mac := hmac.New(sha256.New, []byte(s.data.SessionSecret))
	_, _ = mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload + "|" + sig))
}

func (s *Store) verifySession(token string) (User, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return User{}, false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 3 {
		return User{}, false
	}
	userID, expStr, sig := parts[0], parts[1], parts[2]
	var exp int64
	if _, err := fmt.Sscanf(expStr, "%d", &exp); err != nil || time.Now().Unix() > exp {
		return User{}, false
	}
	mac := hmac.New(sha256.New, []byte(s.data.SessionSecret))
	_, _ = mac.Write([]byte(userID + "|" + expStr))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return User{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.data.Users {
		if u.ID == userID && u.Active {
			return u, true
		}
	}
	return User{}, false
}

func (s *Store) setSessionCookie(w http.ResponseWriter, r *http.Request, userID string) {
	exp := time.Now().Add(sessionDuration).Unix()
	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.signSession(userID, exp),
		Path:     "/",
		MaxAge:   int(sessionDuration.Seconds()),
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Store) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Store) currentUser(r *http.Request) (User, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return User{}, false
	}
	return s.verifySession(c.Value)
}

func (s *Store) FindBySlug(slug string) (QRCodeItem, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, item := range s.data.Items {
		if strings.EqualFold(item.Slug, slug) {
			return item, true
		}
	}
	return QRCodeItem{}, false
}

func (s *Store) RecordScan(qrID, ua, ip, action string) {
	device, osName, browser := parseUserAgent(ua)
	daySalt := time.Now().UTC().Format("2006-01-02")
	sum := sha256.Sum256([]byte(ip + "|" + ua + "|" + daySalt))
	entry := ScanLog{
		ID:          fmt.Sprintf("log_%d", time.Now().UnixNano()),
		QRID:        qrID,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		Device:      device,
		OS:          osName,
		Browser:     browser,
		Action:      action,
		VisitorHash: "v_" + hex.EncodeToString(sum[:6]),
	}
	s.mu.Lock()
	s.data.Logs = append([]ScanLog{entry}, s.data.Logs...)
	_ = s.saveLocked()
	s.mu.Unlock()
}

type DriveMeta struct {
	IsDrive              bool
	ResourceType         string
	Label                string
	ID                   string
	PreviewURL           string
	DownloadURL          string
	DirectOpenURL        string
	SupportsAutoDownload bool
}

var (
	reFolder = regexp.MustCompile(`drive\.google\.com/drive/(?:u/\d+/)?folders/([a-zA-Z0-9_-]{10,})`)
	reDocs   = regexp.MustCompile(`docs\.google\.com/document/d/([a-zA-Z0-9_-]{10,})`)
	reSheets = regexp.MustCompile(`docs\.google\.com/spreadsheets/d/([a-zA-Z0-9_-]{10,})`)
	reSlides = regexp.MustCompile(`docs\.google\.com/presentation/d/([a-zA-Z0-9_-]{10,})`)
	reFile   = regexp.MustCompile(`drive\.google\.com/file/d/([a-zA-Z0-9_-]{10,})`)
	reQuery  = regexp.MustCompile(`drive\.google\.com/(?:open|uc)\?[^#]*\bid=([a-zA-Z0-9_-]{10,})`)
)

func parseDriveURL(raw string) DriveMeta {
	if m := reFolder.FindStringSubmatch(raw); len(m) == 2 {
		id := m[1]
		return DriveMeta{
			IsDrive: true, ResourceType: "folder", Label: "Pasta do Google Drive", ID: id,
			PreviewURL:    "https://drive.google.com/embeddedfolderview?id=" + id + "#grid",
			DirectOpenURL: "https://drive.google.com/drive/folders/" + id,
			DownloadURL:   "https://drive.google.com/drive/folders/" + id,
		}
	}
	if m := reDocs.FindStringSubmatch(raw); len(m) == 2 {
		id := m[1]
		return DriveMeta{
			IsDrive: true, ResourceType: "document", Label: "Google Docs (PDF)", ID: id,
			PreviewURL:           "https://docs.google.com/document/d/" + id + "/preview",
			DirectOpenURL:        "https://docs.google.com/document/d/" + id + "/view",
			DownloadURL:          "https://docs.google.com/document/d/" + id + "/export?format=pdf",
			SupportsAutoDownload: true,
		}
	}
	if m := reSheets.FindStringSubmatch(raw); len(m) == 2 {
		id := m[1]
		return DriveMeta{
			IsDrive: true, ResourceType: "spreadsheet", Label: "Google Sheets (PDF)", ID: id,
			PreviewURL:           "https://docs.google.com/spreadsheets/d/" + id + "/preview",
			DirectOpenURL:        "https://docs.google.com/spreadsheets/d/" + id + "/view",
			DownloadURL:          "https://docs.google.com/spreadsheets/d/" + id + "/export?format=pdf",
			SupportsAutoDownload: true,
		}
	}
	if m := reSlides.FindStringSubmatch(raw); len(m) == 2 {
		id := m[1]
		return DriveMeta{
			IsDrive: true, ResourceType: "presentation", Label: "Google Slides (PDF)", ID: id,
			PreviewURL:           "https://docs.google.com/presentation/d/" + id + "/preview",
			DirectOpenURL:        "https://docs.google.com/presentation/d/" + id + "/view",
			DownloadURL:          "https://docs.google.com/presentation/d/" + id + "/export/pdf",
			SupportsAutoDownload: true,
		}
	}
	if m := reFile.FindStringSubmatch(raw); len(m) == 2 {
		id := m[1]
		return DriveMeta{
			IsDrive: true, ResourceType: "file", Label: "Arquivo Google Drive", ID: id,
			PreviewURL:           "https://drive.google.com/file/d/" + id + "/preview",
			DirectOpenURL:        "https://drive.google.com/file/d/" + id + "/view",
			DownloadURL:          "https://drive.google.com/uc?export=download&id=" + id,
			SupportsAutoDownload: true,
		}
	}
	if m := reQuery.FindStringSubmatch(raw); len(m) == 2 {
		id := m[1]
		return DriveMeta{
			IsDrive: true, ResourceType: "file", Label: "Arquivo Google Drive", ID: id,
			PreviewURL:           "https://drive.google.com/file/d/" + id + "/preview",
			DirectOpenURL:        "https://drive.google.com/file/d/" + id + "/view",
			DownloadURL:          "https://drive.google.com/uc?export=download&id=" + id,
			SupportsAutoDownload: true,
		}
	}
	return DriveMeta{}
}

func parseUserAgent(ua string) (device, osName, browser string) {
	u := strings.ToLower(ua)
	switch {
	case strings.Contains(u, "iphone") || strings.Contains(u, "ipad"):
		device, osName = "iOS", "iOS"
	case strings.Contains(u, "android"):
		device, osName = "Android", "Android"
	case strings.Contains(u, "windows"):
		device, osName = "Desktop", "Windows"
	case strings.Contains(u, "mac os"):
		device, osName = "Desktop", "macOS"
	case strings.Contains(u, "linux"):
		device, osName = "Desktop", "Linux"
	default:
		device, osName = "Desktop", "Desconhecido"
	}
	switch {
	case strings.Contains(u, "samsungbrowser"):
		browser = "Samsung Internet"
	case strings.Contains(u, "edg"):
		browser = "Edge"
	case strings.Contains(u, "chrome") && !strings.Contains(u, "edg"):
		browser = "Chrome"
	case strings.Contains(u, "safari") && !strings.Contains(u, "chrome"):
		browser = "Safari"
	case strings.Contains(u, "firefox"):
		browser = "Firefox"
	default:
		browser = "Navegador"
	}
	return
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return strings.TrimSpace(xri)
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func toPublicUser(u User, qrCount int) PublicUser {
	return PublicUser{
		ID:        u.ID,
		Name:      u.Name,
		Email:     u.Email,
		Role:      u.Role,
		Active:    u.Active,
		CreatedAt: u.CreatedAt,
		QRCount:   qrCount,
	}
}

const appIconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <rect width="512" height="512" rx="128" fill="#2DD4BF"/>
  <g transform="translate(88,88) scale(14)" fill="none" stroke="#09090b" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
    <rect x="3.5" y="3.5" width="6.5" height="6.5" rx="1"/>
    <rect x="14" y="3.5" width="6.5" height="6.5" rx="1"/>
    <rect x="3.5" y="14" width="6.5" height="6.5" rx="1"/>
    <rect x="14" y="14" width="3" height="3"/>
    <path d="M20.5 14v3h-3.5M14 20.5h6.5"/>
  </g>
</svg>`

const manifestJSON = `{
  "name": "Studio QR",
  "short_name": "Studio QR",
  "description": "Estúdio técnico de QR Codes vetoriais, Reconstrução de QR, Motor Google Drive e Telemetria.",
  "start_url": "/",
  "scope": "/",
  "display": "standalone",
  "orientation": "portrait-primary",
  "background_color": "#F8F9FA",
  "theme_color": "#2DD4BF",
  "icons": [
    { "src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable" },
    { "src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable" },
    { "src": "/favicon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any" }
  ]
}`

const serviceWorkerJS = `const CACHE_NAME = 'studio-qr-v2';
self.addEventListener('install', (event) => {
  self.skipWaiting();
});
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});
self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.pathname.startsWith('/api/') || url.pathname.startsWith('/r/')) {
    return;
  }
  event.respondWith(
    fetch(event.request).catch(() => caches.match(event.request))
  );
});`

const driveModalHTML = `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{{.Title}} • Acesso Rápido</title>
  <link rel="icon" type="image/svg+xml" href="/icon.svg" />
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: Inter, system-ui, -apple-system, sans-serif; background: #F8F9FA; color: #111827; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
    .card { width: 100%; max-width: 420px; background: #FFFFFF; border: 0.8px solid #E5E7EB; border-radius: 16px; padding: 28px 24px; text-align: center; box-shadow: 0 12px 32px rgba(17,24,39,0.06); }
    .badge { display: inline-block; padding: 4px 12px; border-radius: 999px; background: #2DD4BF; color: #09090b; font-size: 12px; font-weight: 700; margin-bottom: 12px; }
    h1 { font-size: 19px; line-height: 1.3; margin-bottom: 8px; }
    p { font-size: 13px; color: #4B5563; margin-bottom: 22px; }
    .btn { display: block; width: 100%; padding: 14px 16px; border-radius: 10px; font-size: 14px; font-weight: 700; text-decoration: none; margin-bottom: 10px; transition: background-color 0.18s ease, color 0.18s ease, border-color 0.18s ease; }
    .btn-primary { background: #111827; color: #FFFFFF; border: 0.8px solid #111827; }
    .btn-primary:hover { background: #2DD4BF; color: #111827; border-color: #2DD4BF; }
    .btn-outline { background: #FFFFFF; color: #111827; border: 0.8px solid #111827; }
    .btn-outline:hover { border-color: #2DD4BF; background: #F3F4F6; }
    .foot { margin-top: 16px; font-size: 11px; color: #6B7280; }
    @media (prefers-color-scheme: dark) {
      body { background: #09090b; color: #fafafa; }
      .card { background: #18181b; border-color: rgba(255,255,255,0.08); }
      p, .foot { color: #a1a1aa; }
      .btn-primary { background: #fafafa; color: #09090b; border-color: #fafafa; }
      .btn-primary:hover { background: #2DD4BF; color: #09090b; border-color: #2DD4BF; }
      .btn-outline { background: transparent; color: #fafafa; border-color: rgba(255,255,255,0.22); }
    }
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">{{.Drive.Label}}</span>
    <h1>{{.Title}}</h1>
    <p>Escolha como deseja abrir este material técnico no seu dispositivo:</p>
    <a class="btn btn-primary" href="{{.Drive.PreviewURL}}" onclick="track('drive_view')">Visualizar agora</a>
    {{if .Drive.SupportsAutoDownload}}
    <a class="btn btn-outline" href="{{.Drive.DownloadURL}}" onclick="track('drive_download')">Baixar arquivo</a>
    {{else}}
    <a class="btn btn-outline" href="{{.Drive.DirectOpenURL}}" onclick="track('drive_view')">Abrir pasta no Google Drive</a>
    {{end}}
    <div class="foot">Studio QR • © 2026 Desenvolvido por Heverton Eduardo Peres • Licença MIT</div>
  </main>
  <script>
    function track(action) {
      try {
        navigator.sendBeacon('/api/scan/{{.Slug}}?action=' + encodeURIComponent(action));
      } catch (e) {}
    }
  </script>
</body>
</html>`

var modalTmpl = template.Must(template.New("modal").Parse(driveModalHTML))

func openBrowser(url string) {
	time.Sleep(450 * time.Millisecond)
	switch runtime.GOOS {
	case "windows":
		for _, bin := range []string{"chrome", "msedge"} {
			if err := exec.Command("cmd", "/c", "start", "", bin, "--app="+url).Start(); err == nil {
				return
			}
		}
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
}

func main() {
	port := flag.String("port", "8080", "Porta HTTP do servidor")
	headless := flag.Bool("headless", false, "Não abrir navegador automaticamente (modo Docker/VPS)")
	flag.Parse()

	if envPort := os.Getenv("PORT"); envPort != "" {
		*port = envPort
		*headless = true
	}
	adminUser := os.Getenv("ADMIN_USER")
	adminPass := os.Getenv("ADMIN_PASS")

	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "."
		if exe, err := os.Executable(); err == nil {
			dataDir = filepath.Dir(exe)
		}
	}
	store := NewStore(filepath.Join(dataDir, "qr_studio_data.json"), adminUser, adminPass)

	mux := http.NewServeMux()

	// Healthcheck & PWA Static Assets (Public)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /icon.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write([]byte(appIconSVG))
	})
	serveEmbedded := func(file, ctype string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			raw, err := embeddedWeb.ReadFile("web/" + file)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", ctype)
			w.Header().Set("Cache-Control", "public, max-age=86400")
			_, _ = w.Write(raw)
		}
	}
	mux.HandleFunc("GET /favicon.svg", serveEmbedded("favicon.svg", "image/svg+xml"))
	mux.HandleFunc("GET /icon-192.png", serveEmbedded("icon-192.png", "image/png"))
	mux.HandleFunc("GET /icon-512.png", serveEmbedded("icon-512.png", "image/png"))
	mux.HandleFunc("GET /apple-touch-icon.png", serveEmbedded("apple-touch-icon.png", "image/png"))
	manifestHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
		_, _ = w.Write([]byte(manifestJSON))
	}
	mux.HandleFunc("GET /manifest.webmanifest", manifestHandler)
	mux.HandleFunc("GET /manifest.json", manifestHandler)
	mux.HandleFunc("GET /sw.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write([]byte(serviceWorkerJS))
	})

	// App Shell (Always public — handles Login / Register UI seamlessly in Mobile & PWA!)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		raw, err := embeddedWeb.ReadFile("web/index.html")
		if err != nil {
			http.Error(w, "Interface indisponível", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(raw)
	})

	// ==================== AUTH ENDPOINTS (PWA-SAFE COOKIE SESSIONS) ====================
	mux.HandleFunc("GET /api/auth/me", func(w http.ResponseWriter, r *http.Request) {
		u, ok := store.currentUser(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Não autenticado"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"user": toPublicUser(u, 0)})
	})

	mux.HandleFunc("POST /api/auth/register", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name     string `json:"name"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Dados inválidos."})
			return
		}
		name := strings.TrimSpace(req.Name)
		email := strings.ToLower(strings.TrimSpace(req.Email))
		if len(name) < 2 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Informe seu nome completo."})
			return
		}
		if !strings.Contains(email, "@") || len(email) < 5 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Informe um e-mail válido."})
			return
		}
		if len(req.Password) < 6 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "A senha precisa ter pelo menos 6 caracteres."})
			return
		}

		store.mu.Lock()
		for _, existing := range store.data.Users {
			if strings.EqualFold(existing.Email, email) {
				store.mu.Unlock()
				writeJSON(w, http.StatusConflict, map[string]string{"error": "Este e-mail já possui conta. Faça login."})
				return
			}
		}
		role := "user"
		if len(store.data.Users) == 0 {
			role = "superadmin"
		}
		u := User{
			ID:           "usr_" + randomHex(8),
			Name:         name,
			Email:        email,
			PasswordHash: hashPassword(req.Password),
			Role:         role,
			Active:       true,
			CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		}
		store.data.Users = append(store.data.Users, u)
		_ = store.saveLocked()
		store.mu.Unlock()

		store.setSessionCookie(w, r, u.ID)
		writeJSON(w, http.StatusCreated, map[string]any{"user": toPublicUser(u, 0)})
	})

	mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Dados inválidos."})
			return
		}
		email := strings.ToLower(strings.TrimSpace(req.Email))
		store.mu.RLock()
		var matched *User
		for i := range store.data.Users {
			if strings.EqualFold(store.data.Users[i].Email, email) {
				u := store.data.Users[i]
				matched = &u
				break
			}
		}
		store.mu.RUnlock()

		if matched == nil || !verifyPassword(matched.PasswordHash, req.Password) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "E-mail ou senha incorretos."})
			return
		}
		if !matched.Active {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Conta desativada pelo administrador."})
			return
		}
		store.setSessionCookie(w, r, matched.ID)
		writeJSON(w, http.StatusOK, map[string]any{"user": toPublicUser(*matched, 0)})
	})

	mux.HandleFunc("POST /api/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		store.clearSessionCookie(w, r)
		w.WriteHeader(http.StatusNoContent)
	})

	// ==================== PUBLIC SHORT-LINK & DRIVE MODAL ====================
	mux.HandleFunc("GET /r/{slug}", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		item, ok := store.FindBySlug(slug)
		if !ok || !item.Active {
			http.Error(w, "QR Code não encontrado ou pausado.", http.StatusNotFound)
			return
		}
		ip := clientIP(r)
		drive := parseDriveURL(item.DestinationURL)
		if drive.IsDrive {
			switch item.DriveMode {
			case "download":
				store.RecordScan(item.ID, r.UserAgent(), ip, "drive_download")
				if drive.SupportsAutoDownload {
					http.Redirect(w, r, drive.DownloadURL, http.StatusFound)
					return
				}
				http.Redirect(w, r, drive.DirectOpenURL, http.StatusFound)
				return
			case "preview":
				store.RecordScan(item.ID, r.UserAgent(), ip, "drive_view")
				http.Redirect(w, r, drive.PreviewURL, http.StatusFound)
				return
			default:
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_ = modalTmpl.Execute(w, map[string]any{
					"Title": item.Title,
					"Slug":  item.Slug,
					"Drive": drive,
				})
				return
			}
		}
		store.RecordScan(item.ID, r.UserAgent(), ip, "redirect")
		target := strings.TrimSpace(item.DestinationURL)
		if target != "" && !strings.Contains(target, "://") && !strings.HasPrefix(target, "mailto:") && !strings.HasPrefix(target, "tel:") {
			target = "https://" + target
		}
		http.Redirect(w, r, target, http.StatusFound)
	})

	mux.HandleFunc("POST /api/scan/{slug}", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		action := r.URL.Query().Get("action")
		if action == "" {
			action = "drive_view"
		}
		if item, ok := store.FindBySlug(slug); ok {
			store.RecordScan(item.ID, r.UserAgent(), clientIP(r), action)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// ==================== PROTECTED USER CRUD & TELEMETRY ====================
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		u, ok := store.currentUser(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Faça login para continuar."})
			return
		}
		store.mu.RLock()
		defer store.mu.RUnlock()
		if u.Role == "superadmin" {
			writeJSON(w, http.StatusOK, map[string]any{"items": store.data.Items, "logs": store.data.Logs})
			return
		}
		allowedIDs := map[string]bool{}
		items := make([]QRCodeItem, 0)
		for _, it := range store.data.Items {
			if it.OwnerID == u.ID {
				items = append(items, it)
				allowedIDs[it.ID] = true
			}
		}
		logs := make([]ScanLog, 0)
		for _, lg := range store.data.Logs {
			if allowedIDs[lg.QRID] {
				logs = append(logs, lg)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items, "logs": logs})
	})

	mux.HandleFunc("POST /api/qrcodes", func(w http.ResponseWriter, r *http.Request) {
		u, ok := store.currentUser(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sessão expirada. Faça login novamente."})
			return
		}
		var item QRCodeItem
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON inválido."})
			return
		}
		item.Slug = strings.ToLower(strings.TrimSpace(item.Slug))
		if item.Slug == "" {
			item.Slug = "qr-" + randomHex(3)
		}

		store.mu.Lock()
		// Prevent slug collision with another QR code
		for _, existing := range store.data.Items {
			if strings.EqualFold(existing.Slug, item.Slug) && existing.ID != item.ID {
				store.mu.Unlock()
				writeJSON(w, http.StatusConflict, map[string]string{"error": "O código curto /r/" + item.Slug + " já está em uso. Escolha outro."})
				return
			}
		}
		updated := false
		for i := range store.data.Items {
			if store.data.Items[i].ID == item.ID {
				if store.data.Items[i].OwnerID != u.ID && u.Role != "superadmin" {
					store.mu.Unlock()
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "Sem permissão para editar este QR Code."})
					return
				}
				item.OwnerID = store.data.Items[i].OwnerID
				store.data.Items[i] = item
				updated = true
				break
			}
		}
		if !updated {
			item.OwnerID = u.ID
			if item.CreatedAt == "" {
				item.CreatedAt = time.Now().UTC().Format(time.RFC3339)
			}
			store.data.Items = append([]QRCodeItem{item}, store.data.Items...)
		}
		_ = store.saveLocked()
		store.mu.Unlock()
		writeJSON(w, http.StatusOK, item)
	})

	mux.HandleFunc("DELETE /api/qrcodes/{id}", func(w http.ResponseWriter, r *http.Request) {
		u, ok := store.currentUser(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Faça login para continuar."})
			return
		}
		id := r.PathValue("id")
		store.mu.Lock()
		canDelete := false
		filteredItems := make([]QRCodeItem, 0, len(store.data.Items))
		for _, it := range store.data.Items {
			if it.ID == id {
				if it.OwnerID == u.ID || u.Role == "superadmin" {
					canDelete = true
					continue
				}
				store.mu.Unlock()
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "Sem permissão para excluir este QR Code."})
				return
			}
			filteredItems = append(filteredItems, it)
		}
		if canDelete {
			filteredLogs := make([]ScanLog, 0, len(store.data.Logs))
			for _, lg := range store.data.Logs {
				if lg.QRID != id {
					filteredLogs = append(filteredLogs, lg)
				}
			}
			store.data.Items = filteredItems
			store.data.Logs = filteredLogs
			_ = store.saveLocked()
		}
		store.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})

	// ==================== SUPERADMIN USER MANAGEMENT ====================
	mux.HandleFunc("GET /api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		u, ok := store.currentUser(r)
		if !ok || u.Role != "superadmin" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Acesso restrito ao Superadmin."})
			return
		}
		store.mu.RLock()
		defer store.mu.RUnlock()
		counts := map[string]int{}
		for _, it := range store.data.Items {
			counts[it.OwnerID]++
		}
		list := make([]PublicUser, 0, len(store.data.Users))
		for _, usr := range store.data.Users {
			list = append(list, toPublicUser(usr, counts[usr.ID]))
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": list})
	})

	mux.HandleFunc("POST /api/admin/users/{id}/toggle", func(w http.ResponseWriter, r *http.Request) {
		u, ok := store.currentUser(r)
		if !ok || u.Role != "superadmin" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Acesso restrito ao Superadmin."})
			return
		}
		id := r.PathValue("id")
		if id == u.ID {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Não é possível desativar sua própria conta."})
			return
		}
		store.mu.Lock()
		for i := range store.data.Users {
			if store.data.Users[i].ID == id {
				store.data.Users[i].Active = !store.data.Users[i].Active
				_ = store.saveLocked()
				updated := toPublicUser(store.data.Users[i], 0)
				store.mu.Unlock()
				writeJSON(w, http.StatusOK, updated)
				return
			}
		}
		store.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Usuário não encontrado."})
	})

	mux.HandleFunc("DELETE /api/admin/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		u, ok := store.currentUser(r)
		if !ok || u.Role != "superadmin" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Acesso restrito ao Superadmin."})
			return
		}
		id := r.PathValue("id")
		if id == u.ID {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Não é possível excluir sua própria conta."})
			return
		}
		store.mu.Lock()
		keptUsers := make([]User, 0, len(store.data.Users))
		for _, usr := range store.data.Users {
			if usr.ID != id {
				keptUsers = append(keptUsers, usr)
			}
		}
		removedQR := map[string]bool{}
		keptItems := make([]QRCodeItem, 0, len(store.data.Items))
		for _, it := range store.data.Items {
			if it.OwnerID == id {
				removedQR[it.ID] = true
				continue
			}
			keptItems = append(keptItems, it)
		}
		keptLogs := make([]ScanLog, 0, len(store.data.Logs))
		for _, lg := range store.data.Logs {
			if !removedQR[lg.QRID] {
				keptLogs = append(keptLogs, lg)
			}
		}
		store.data.Users = keptUsers
		store.data.Items = keptItems
		store.data.Logs = keptLogs
		_ = store.saveLocked()
		store.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})

	addr := ":" + *port
	url := "http://localhost:" + *port
	if !*headless {
		go openBrowser(url)
	}
	log.Printf("Studio QR v3.0 (Kraften V5 + Multi-User + PWA) ativo em %s | Dados: %s", url, dataDir)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}
