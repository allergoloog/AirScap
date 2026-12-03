package webui

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/mzyy94/airscap/internal/config"
	"github.com/mzyy94/airscap/internal/scanner"
	"github.com/mzyy94/airscap/internal/vens"
	"github.com/mzyy94/airscap/ndlocr"
	_ "golang.org/x/image/tiff"
)

//go:embed static
var staticFS embed.FS

type handler struct {
	adapter      *scanner.ESCLAdapter
	sc           *scanner.Scanner
	listenPort   int
	settings     *config.Store
	scanStatus   *scanner.ScanJobStatus // nil when button listener is disabled
	version      string
	scanGuard    *scanner.ScanGuard // shared with button listener for scan exclusion
	ocrAvailable bool               // true when OCR engine is initialized
	ocrEngine    *ndlocr.Engine     // nil when OCR is not available

	// The last preview, kept so it can be sent to the destination.
	previewMu sync.Mutex
	preview   *keptPreview
	job       *previewJob // the preview scan that runs or ran last
}

// previewJob is a preview scan running in the background. The browser
// polls for it: a scan can take minutes (600 dpi, several sheets), longer
// than browsers wait for an answer (Safari gives up after 60 s).
type previewJob struct {
	id    string
	done  bool
	err   string
	pages []previewPage
}

type previewPage struct {
	DataURL string `json:"dataUrl"`
	Width   int    `json:"width,omitempty"`
	Height  int    `json:"height,omitempty"`
	DPI     int    `json:"dpi,omitempty"`
	Size    int    `json:"size"`
}

// keptPreview is a scanned preview that can still be sent.
type keptPreview struct {
	id    string
	pages []vens.Page
	cfg   vens.ScanConfig
	at    time.Time
}

// previewKeep is how long a preview can be sent after scanning it.
const previewKeep = 30 * time.Minute

// NewHandler creates an HTTP handler for the Web UI.
func NewHandler(sc *scanner.Scanner, adapter *scanner.ESCLAdapter, listenPort int, settings *config.Store, scanStatus *scanner.ScanJobStatus, version string, scanGuard *scanner.ScanGuard, ocrEngine *ndlocr.Engine) http.Handler {
	h := &handler{adapter: adapter, sc: sc, listenPort: listenPort, settings: settings, scanStatus: scanStatus, version: version, scanGuard: scanGuard, ocrAvailable: ocrEngine != nil, ocrEngine: ocrEngine}
	mux := http.NewServeMux()
	staticContent, _ := fs.Sub(staticFS, "static")
	mux.HandleFunc("GET /api/status", h.handleStatus)
	mux.HandleFunc("GET /api/settings", h.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", h.handlePutSettings)
	mux.HandleFunc("GET /api/scan/status", h.handleScanStatus)
	mux.HandleFunc("POST /api/scan/preview", h.handleScanPreview)
	mux.HandleFunc("POST /api/scan/preview/send", h.handleSendPreview)
	mux.HandleFunc("GET /api/scan/preview/{id}", h.handlePreviewResult)
	mux.HandleFunc("POST /api/paperless/test", h.handlePaperlessTest)
	mux.Handle("GET /", http.FileServer(http.FS(staticContent)))
	return mux
}

type statusResponse struct {
	Online       bool       `json:"online"`
	State        string     `json:"state"`
	ADF          *adfStatus `json:"adf,omitempty"`
	Device       deviceInfo `json:"device"`
	Caps         capsInfo   `json:"capabilities"`
	ESCLUrl      string     `json:"esclUrl"`
	UpdatedAt    string     `json:"updatedAt"`
	Version      string     `json:"version"`
	OCRAvailable bool       `json:"ocrAvailable"`
}

type adfStatus struct {
	Loaded bool   `json:"loaded"`
	Error  string `json:"error,omitempty"` // "jam", "hatchOpen", "multiFeed", "error", or ""
}

type deviceInfo struct {
	Name             string `json:"name"`
	Serial           string `json:"serial"`
	Host             string `json:"host"`
	FirmwareRevision string `json:"firmwareRevision,omitempty"`
	WifiState        string `json:"wifiState"` // "strong", "normal", "weak", "disconnected", or "unknown"
}

type capsInfo struct {
	Resolutions []int    `json:"resolutions"`
	ColorModes  []string `json:"colorModes"`
	Duplex      bool     `json:"duplex"`
	Formats     []string `json:"formats"`
}

func (h *handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	online := h.sc.Online()
	state := "idle"
	if !online {
		state = "offline"
	}

	resp := statusResponse{
		Online: online,
		State:  state,
		Device: deviceInfo{
			Name:             h.sc.MakeAndModel(),
			Serial:           h.sc.Serial(),
			Host:             h.sc.Host(),
			FirmwareRevision: h.sc.FirmwareRevision(),
			WifiState:        wifiStateString(h.sc.WifiState()),
		},
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
		Version:      h.version,
		OCRAvailable: h.ocrAvailable,
	}

	if online {
		hasPaper, err := h.adapter.CheckADFStatus()
		if err == nil {
			adf := &adfStatus{Loaded: hasPaper}
			switch h.adapter.LastErrorKind() {
			case vens.ScanErrPaperJam:
				adf.Error = "jam"
			case vens.ScanErrCoverOpen:
				adf.Error = "hatchOpen"
			case vens.ScanErrMultiFeed:
				adf.Error = "multiFeed"
			case vens.ScanErrGeneric:
				adf.Error = "error"
			}
			if adf.Error != "" {
				resp.State = "error"
			}
			resp.ADF = adf
		} else {
			// CheckADFStatus failed; still report cached error state
			adf := &adfStatus{}
			switch h.adapter.LastErrorKind() {
			case vens.ScanErrPaperJam:
				adf.Error = "jam"
			case vens.ScanErrCoverOpen:
				adf.Error = "hatchOpen"
			case vens.ScanErrMultiFeed:
				adf.Error = "multiFeed"
			case vens.ScanErrGeneric:
				adf.Error = "error"
			}
			if adf.Error != "" {
				resp.State = "error"
				resp.ADF = adf
			}
		}
	}

	caps := h.adapter.Capabilities()
	// The iX1500 offers 600 dpi (200 would be scanned at 300); before the
	// first discovery both are offered, so a saved choice is not reset.
	resolutions := []int{0, 150, 200, 300}
	if h.sc != nil {
		switch h.sc.Format() {
		case "ssNR":
			resolutions = []int{0, 150, 300, 600}
		case "":
			resolutions = []int{0, 150, 200, 300, 600}
		}
	}
	resp.Caps = capsInfo{
		Resolutions: resolutions,
		ColorModes:  []string{"auto", "color", "grayscale", "bw"},
		Duplex:      caps.ADFDuplex != nil,
		Formats:     caps.DocumentFormats,
	}

	localIP := vens.GetLocalIP(h.sc.Host())
	resp.ESCLUrl = fmt.Sprintf("http://%s:%d/eSCL", localIP, h.listenPort)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// --- Settings API ---

func (h *handler) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// Secrets (FTP password, Paperless token) are never sent to the browser.
	json.NewEncoder(w).Encode(h.settings.Get().Public())
}

func (h *handler) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var s config.Settings
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if err := config.CheckSavePath(s.SavePath); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.settings.Update(s); err != nil {
		slog.Warn("settings save failed", "err", err)
		http.Error(w, "failed to save settings", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.settings.Get().Public())
}

// --- Scan Status API ---

func (h *handler) handleScanStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if h.scanStatus == nil {
		json.NewEncoder(w).Encode(scanner.ScanJobStatus{})
		return
	}
	json.NewEncoder(w).Encode(h.scanStatus.Snapshot())
}

// --- Scan Preview API ---

// handleScanPreview starts a preview scan and answers at once with its
// ID; GET /api/scan/preview/{id} gives the pages when it is done.
func (h *handler) handleScanPreview(w http.ResponseWriter, r *http.Request) {
	if !h.scanGuard.TryAcquire() {
		writeJSONError(w, http.StatusConflict, "scan_in_progress")
		return
	}
	if !h.sc.Online() {
		h.scanGuard.Release()
		writeJSONError(w, http.StatusServiceUnavailable, "scanner_offline")
		return
	}

	cfg := scanner.SettingsToScanConfig(h.settings.Get())
	job := &previewJob{id: newPreviewID()}
	h.previewMu.Lock()
	h.job = job
	h.previewMu.Unlock()

	go func() {
		defer h.scanGuard.Release()
		slog.Info("scan preview starting", "colorMode", cfg.ColorMode, "quality", cfg.Quality, "duplex", cfg.Duplex)
		pages, err := h.sc.Scan(cfg, nil)
		if err == nil && len(pages) == 0 {
			err = errors.New("no pages scanned")
		}
		if err != nil {
			slog.Error("scan preview failed", "err", err)
			h.finishPreview(job, nil, nil, cfg, err)
			return
		}
		slog.Info("scan preview complete", "pages", len(pages))
		h.finishPreview(job, previewPages(pages), pages, cfg, nil)
	}()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]any{"previewId": job.id})
}

// finishPreview records the outcome of a preview scan and keeps its pages
// for sending.
func (h *handler) finishPreview(job *previewJob, result []previewPage, pages []vens.Page, cfg vens.ScanConfig, err error) {
	h.previewMu.Lock()
	defer h.previewMu.Unlock()
	job.done = true
	if err != nil {
		job.err = err.Error()
		return
	}
	job.pages = result
	h.preview = &keptPreview{id: job.id, pages: pages, cfg: cfg, at: time.Now()}
}

// handlePreviewResult answers 202 while the preview scan runs, then the
// pages (200) or the error (500). An unknown ID gives 404.
func (h *handler) handlePreviewResult(w http.ResponseWriter, r *http.Request) {
	h.previewMu.Lock()
	job := h.job
	var done bool
	var errMsg string
	var pages []previewPage
	if job != nil && job.id == r.PathValue("id") {
		done, errMsg, pages = job.done, job.err, job.pages
	} else {
		job = nil
	}
	h.previewMu.Unlock()

	switch {
	case job == nil:
		writeJSONError(w, http.StatusNotFound, "preview_expired")
	case !done:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]any{"scanning": true})
	case errMsg != "":
		writeJSONError(w, http.StatusInternalServerError, errMsg)
	default:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"pages": pages, "previewId": job.id})
	}
}

// previewPages turns scanned pages into images the browser can show.
func previewPages(pages []vens.Page) []previewPage {
	result := make([]previewPage, len(pages))
	for i, p := range pages {
		mime := detectImageMIME(p.JPEG)
		pp := previewPage{
			DataURL: fmt.Sprintf("data:%s;base64,%s", mime, base64.StdEncoding.EncodeToString(p.JPEG)),
			Size:    len(p.JPEG),
		}
		if c, _, err := image.DecodeConfig(bytes.NewReader(p.JPEG)); err == nil {
			pp.Width = c.Width
			pp.Height = c.Height
		}
		if p.PixelSize != nil {
			pp.DPI = p.PixelSize.XRes
		}
		result[i] = pp
	}
	return result
}

func newPreviewID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// handleSendPreview sends the last preview to the configured destination,
// as if it had been scanned with the button. A preview is sent only once.
func (h *handler) handleSendPreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PreviewID string `json:"previewId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PreviewID == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid request")
		return
	}
	s := h.settings.Get()
	dest, err := scanner.Destination(s)
	if err != nil {
		writeJSONError(w, http.StatusConflict, "no_destination")
		return
	}

	// Not while a scan runs: the shared status would be overwritten.
	if !h.scanGuard.TryAcquire() {
		writeJSONError(w, http.StatusConflict, "scan_in_progress")
		return
	}
	defer h.scanGuard.Release()

	h.previewMu.Lock()
	p := h.preview
	if p == nil || p.id != req.PreviewID || time.Since(p.at) > previewKeep {
		h.previewMu.Unlock()
		writeJSONError(w, http.StatusGone, "preview_expired")
		return
	}
	h.preview = nil // taken: a second click cannot send it twice
	h.previewMu.Unlock()

	err = scanner.DeliverPages(p.pages, p.cfg, s, h.ocrEngine)
	if h.scanStatus != nil {
		h.scanStatus.SetResult(err, len(p.pages), dest)
	}
	if err != nil {
		slog.Error("sending preview failed", "err", err)
		if errors.Is(err, scanner.ErrNoDestination) {
			writeJSONError(w, http.StatusConflict, "no_destination")
			return
		}
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"pages": len(p.pages), "destination": s.SaveType})
}

// detectImageMIME returns the MIME type based on magic bytes.
// TIFF: 49 49 2A 00 (little-endian) or 4D 4D 00 2A (big-endian)
// JPEG: FF D8 FF
func detectImageMIME(data []byte) string {
	if len(data) >= 4 {
		if data[0] == 0x49 && data[1] == 0x49 && data[2] == 0x2A && data[3] == 0x00 {
			return "image/tiff"
		}
		if data[0] == 0x4D && data[1] == 0x4D && data[2] == 0x00 && data[3] == 0x2A {
			return "image/tiff"
		}
	}
	return "image/jpeg"
}

func wifiStateString(state uint32) string {
	switch state {
	case 0:
		return "disconnected"
	case 1:
		return "weak"
	case 2:
		return "normal"
	case 3:
		return "strong"
	default:
		return "unknown"
	}
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
