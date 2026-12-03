package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jlaffaye/ftp"

	"github.com/mzyy94/airscap/internal/config"
	"github.com/mzyy94/airscap/internal/vens"
	"github.com/mzyy94/airscap/ndlocr"
)

// ScanJobStatus tracks the state of a button-triggered scan job.
type ScanJobStatus struct {
	mu        sync.RWMutex
	Scanning  bool   `json:"scanning"`
	LastError string `json:"lastError,omitempty"`
	LastScan  string `json:"lastScan,omitempty"` // RFC3339
	Pages     int    `json:"pages"`
	FilePath  string `json:"filePath,omitempty"`
}

// Snapshot returns a copy of the current status.
func (s *ScanJobStatus) Snapshot() ScanJobStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ScanJobStatus{
		Scanning:  s.Scanning,
		LastError: s.LastError,
		LastScan:  s.LastScan,
		Pages:     s.Pages,
		FilePath:  s.FilePath,
	}
}

// SetScanning marks the scan as in-progress.
func (s *ScanJobStatus) SetScanning(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Scanning = v
	if v {
		s.LastError = ""
	}
}

// SetResult records the outcome of a completed scan.
func (s *ScanJobStatus) SetResult(err error, pages int, filePath string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Scanning = false
	s.LastScan = time.Now().UTC().Format(time.RFC3339)
	s.Pages = pages
	s.FilePath = filePath
	if err != nil {
		s.LastError = err.Error()
	} else {
		s.LastError = ""
	}
}

// SettingsToScanConfig converts config.Settings to vens.ScanConfig.
func SettingsToScanConfig(s config.Settings) vens.ScanConfig {
	cfg := vens.DefaultScanConfig()

	switch s.ColorMode {
	case "auto":
		cfg.ColorMode = vens.ColorAuto
	case "color":
		cfg.ColorMode = vens.ColorColor
	case "grayscale":
		cfg.ColorMode = vens.ColorGray
	case "bw":
		cfg.ColorMode = vens.ColorBW
	default:
		cfg.ColorMode = vens.ColorAuto
	}

	switch s.Resolution {
	case 0:
		cfg.Quality = vens.QualityAuto
	case 150:
		cfg.Quality = vens.QualityNormal
	case 200:
		cfg.Quality = vens.QualityFine
	case 300:
		cfg.Quality = vens.QualitySuperFine
	case 600:
		cfg.Quality = vens.QualityExcellent
	default:
		cfg.Quality = vens.QualityAuto
	}

	cfg.Duplex = s.Duplex
	if s.BlankPageRemoval != nil {
		cfg.BlankPageRemoval = *s.BlankPageRemoval
	}
	cfg.BleedThrough = s.BleedThrough
	cfg.BWDensity = s.BWDensity
	// Compression: 1(best quality)..5(most compressed) → VENS 0x0D..0x09
	compression := s.Compression
	if compression < 1 || compression > 5 {
		compression = 3
	}
	cfg.CompressionArg = byte(0x0E - compression)

	// Paper size for button scan
	switch s.PaperSize {
	case "a4":
		cfg.PaperSize = vens.PaperA4
		dim := vens.PaperDimensions[vens.PaperA4]
		cfg.PaperWidth = dim.Width
		cfg.PaperHeight = dim.Height
	case "a5":
		cfg.PaperSize = vens.PaperA5
		dim := vens.PaperDimensions[vens.PaperA5]
		cfg.PaperWidth = dim.Width
		cfg.PaperHeight = dim.Height
	case "business_card":
		cfg.PaperSize = vens.PaperBusinessCard
		dim := vens.PaperDimensions[vens.PaperBusinessCard]
		cfg.PaperWidth = dim.Width
		cfg.PaperHeight = dim.Height
	case "postcard":
		cfg.PaperSize = vens.PaperPostcard
		dim := vens.PaperDimensions[vens.PaperPostcard]
		cfg.PaperWidth = dim.Width
		cfg.PaperHeight = dim.Height
	}

	return cfg
}

// scanWithPartial runs a scan and returns non-empty pages even on error,
// so that partial results can still be saved when the scanner hangs midway.
func scanWithPartial(sc *Scanner, cfg vens.ScanConfig) ([]vens.Page, error) {
	pages, err := sc.Scan(cfg, nil)
	var nonEmpty []vens.Page
	for _, p := range pages {
		if len(p.JPEG) > 0 {
			nonEmpty = append(nonEmpty, p)
		}
	}
	if err != nil && len(nonEmpty) > 0 {
		slog.Warn("scan failed partway, saving partial result", "err", err, "pages", len(nonEmpty))
	}
	return nonEmpty, err
}

// generatePDFData generates PDF data, using OCR when engine is non-nil.
func generatePDFData(pages []vens.Page, dpi int, isBW bool, engine *ndlocr.Engine) ([]byte, error) {
	if engine != nil {
		data, err := GenerateOCRPDF(context.Background(), pages, dpi, isBW, engine)
		if err != nil {
			slog.Warn("OCR PDF generation failed, falling back to plain PDF", "err", err)
			return GeneratePDF(pages, dpi, isBW)
		}
		return data, nil
	}
	return GeneratePDF(pages, dpi, isBW)
}

// FallbackDir is where button scans are kept when delivery to FTP or
// Paperless-ngx fails, so the scanned paper is not lost. Files go into an
// "unsent" subdirectory. Empty disables the fallback.
var FallbackDir string

// outputFile is one file produced from a scan, ready to be delivered.
type outputFile struct {
	Name string
	Data []byte
}

// buildOutputs turns scanned pages into the files to deliver: a single PDF,
// or one image file per page (JPEG, or TIFF for black-and-white).
func buildOutputs(pages []vens.Page, cfg vens.ScanConfig, format string, ocrEngine *ndlocr.Engine, now time.Time) ([]outputFile, error) {
	timestamp := now.Format("20060102_150405")
	dpi := vens.QualityDPI[cfg.Quality]
	if dpi == 0 {
		dpi = 300
	}
	isBW := cfg.ColorMode == vens.ColorBW

	if format == "application/pdf" {
		data, err := generatePDFData(pages, dpi, isBW, ocrEngine)
		if err != nil {
			return nil, fmt.Errorf("generate PDF: %w", err)
		}
		return []outputFile{{Name: fmt.Sprintf("scan_%s.pdf", timestamp), Data: data}}, nil
	}

	// Individual image files: extension matches actual data format
	ext := "jpg"
	if isBW {
		ext = "tiff"
	}
	files := make([]outputFile, len(pages))
	for i, p := range pages {
		files[i] = outputFile{Name: fmt.Sprintf("scan_%s_%03d.%s", timestamp, i+1, ext), Data: p.JPEG}
	}
	return files, nil
}

// writeFileAtomic writes data to dir/name through a hidden temporary file
// and a rename, so programs watching dir (such as the Paperless-ngx consumer)
// never see a partially written file. Paperless ignores dot-files by default.
// The file gets mode perm.
func writeFileAtomic(dir, name string, data []byte, perm os.FileMode) (string, error) {
	final := filepath.Join(dir, name)
	tmp, err := os.CreateTemp(dir, "."+name+".*.part")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return "", err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		os.Remove(tmpName)
		return "", err
	}
	if err := os.Rename(tmpName, final); err != nil {
		os.Remove(tmpName)
		return "", err
	}
	return final, nil
}

// keepUnsent stores files that could not be delivered in FallbackDir/unsent
// and returns an error that says where they are.
func keepUnsent(files []outputFile, deliveryErr error) error {
	if FallbackDir == "" {
		return deliveryErr
	}
	// Unsent scans can be private documents: readable by AirScap only.
	dir := filepath.Join(FallbackDir, "unsent")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		slog.Error("could not create fallback directory", "dir", dir, "err", err)
		return deliveryErr
	}
	if err := os.Chmod(dir, 0o700); err != nil { // older versions made it 0755
		slog.Warn("could not restrict fallback directory", "dir", dir, "err", err)
	}
	for _, f := range files {
		if _, err := writeFileAtomic(dir, f.Name, f.Data, 0o600); err != nil {
			slog.Error("could not keep unsent scan", "file", f.Name, "err", err)
			return deliveryErr
		}
	}
	slog.Warn("delivery failed, scan kept locally", "dir", dir, "files", len(files))
	return fmt.Errorf("%w (scan kept in %s)", deliveryErr, dir)
}

// scannedJob is the result of scanning for a button job.
type scannedJob struct {
	Pages   int          // number of pages scanned
	Files   []outputFile // files to deliver
	ScanErr error        // set if the scan stopped partway; Files hold the pages scanned so far
}

// scanForJob runs the scan for a button job and builds the output files.
func scanForJob(sc *Scanner, cfg vens.ScanConfig, format string, ocrEngine *ndlocr.Engine) (scannedJob, error) {
	pages, scanErr := scanWithPartial(sc, cfg)
	if len(pages) == 0 {
		if scanErr != nil {
			return scannedJob{}, fmt.Errorf("scan: %w", scanErr)
		}
		return scannedJob{}, fmt.Errorf("scan returned no pages")
	}
	files, err := buildOutputs(pages, cfg, format, ocrEngine, time.Now())
	if err != nil {
		return scannedJob{Pages: len(pages)}, err
	}
	return scannedJob{Pages: len(pages), Files: files, ScanErr: scanErr}, nil
}

// done reports the job result, mentioning a partial scan if there was one.
func (j scannedJob) done() (int, error) {
	if j.ScanErr != nil {
		return j.Pages, fmt.Errorf("scan: %w", j.ScanErr)
	}
	return j.Pages, nil
}

// RunSaveJob executes a scan and saves the result to the filesystem.
// ocrEngine may be nil to disable OCR.
func RunSaveJob(sc *Scanner, cfg vens.ScanConfig, format string, savePath string, ocrEngine *ndlocr.Engine) (int, error) {
	if err := config.CheckSavePath(savePath); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(savePath, 0755); err != nil {
		return 0, fmt.Errorf("create save directory: %w", err)
	}

	slog.Info("button scan starting", "format", format, "savePath", savePath)
	job, err := scanForJob(sc, cfg, format, ocrEngine)
	if err != nil {
		return job.Pages, err
	}
	if err := deliverLocal(job.Files, savePath); err != nil {
		return job.Pages, err
	}
	slog.Info("scan saved", "path", savePath, "pages", job.Pages, "files", len(job.Files))
	return job.done()
}

func deliverLocal(files []outputFile, savePath string) error {
	// Checked again at write time: the folder may have changed since the
	// settings were saved, or come from an older settings file.
	if err := config.CheckSavePath(savePath); err != nil {
		return keepUnsent(files, err)
	}
	if err := os.MkdirAll(savePath, 0755); err != nil {
		return keepUnsent(files, fmt.Errorf("create save directory: %w", err))
	}
	for i, f := range files {
		// 0644: the consumer of the folder (Paperless) may run as another user.
		if _, err := writeFileAtomic(savePath, f.Name, f.Data, 0o644); err != nil {
			return keepUnsent(files[i:], fmt.Errorf("write %s: %w", f.Name, err))
		}
	}
	return nil
}

// RunFTPJob executes a scan and uploads the result to an FTP server.
// ocrEngine may be nil to disable OCR.
func RunFTPJob(sc *Scanner, cfg vens.ScanConfig, format string, s config.Settings, ocrEngine *ndlocr.Engine) (int, error) {
	host := s.FTPHost
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "21")
	}

	slog.Info("button scan starting (FTP)", "format", format, "host", host)
	job, err := scanForJob(sc, cfg, format, ocrEngine)
	if err != nil {
		return job.Pages, err
	}
	if err := deliverFTP(job.Files, s); err != nil {
		return job.Pages, err
	}
	slog.Info("scan uploaded via FTP", "pages", job.Pages, "files", len(job.Files))
	return job.done()
}

func deliverFTP(files []outputFile, s config.Settings) error {
	host := s.FTPHost
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "21")
	}
	conn, err := ftp.Dial(host, ftp.DialWithTimeout(10*time.Second))
	if err != nil {
		return keepUnsent(files, fmt.Errorf("FTP connect: %w", err))
	}
	defer conn.Quit()

	user := s.FTPUser
	if user == "" {
		user = "anonymous"
	}
	if err := conn.Login(user, s.FTPPassword); err != nil {
		return keepUnsent(files, fmt.Errorf("FTP login: %w", err))
	}
	for i, f := range files {
		if err := conn.Stor(f.Name, bytes.NewReader(f.Data)); err != nil {
			return keepUnsent(files[i:], fmt.Errorf("FTP upload %s: %w", f.Name, err))
		}
	}
	return nil
}

// RunPaperlessJob executes a scan and uploads the result to Paperless-ngx.
// ocrEngine may be nil to disable OCR.
func RunPaperlessJob(sc *Scanner, cfg vens.ScanConfig, format string, s config.Settings, ocrEngine *ndlocr.Engine) (int, error) {
	baseURL := strings.TrimRight(s.PaperlessURL, "/")

	slog.Info("button scan starting (Paperless-ngx)", "format", format, "url", baseURL)
	job, err := scanForJob(sc, cfg, format, ocrEngine)
	if err != nil {
		return job.Pages, err
	}
	if err := deliverPaperless(job.Files, s); err != nil {
		return job.Pages, err
	}
	slog.Info("scan uploaded to Paperless-ngx", "pages", job.Pages, "files", len(job.Files))
	return job.done()
}

func deliverPaperless(files []outputFile, s config.Settings) error {
	baseURL := strings.TrimRight(s.PaperlessURL, "/")
	for i, f := range files {
		if err := uploadToPaperless(baseURL, s.PaperlessToken, f.Name, f.Data); err != nil {
			return keepUnsent(files[i:], fmt.Errorf("paperless upload %s: %w", f.Name, err))
		}
	}
	return nil
}

// ErrNoDestination: the settings name no usable destination for scans.
var ErrNoDestination = errors.New("no destination configured")

// Destination checks the configured destination of button scans and
// returns a short description of it (path, host or URL).
func Destination(s config.Settings) (string, error) {
	switch s.SaveType {
	case "local":
		if s.SavePath != "" {
			return s.SavePath, nil
		}
	case "ftp":
		if s.FTPHost != "" {
			return s.FTPHost, nil
		}
	case "paperless":
		if s.PaperlessURL != "" {
			return s.PaperlessURL, nil
		}
	}
	return "", ErrNoDestination
}

// DeliverPages sends pages that were already scanned (for example a preview
// in the web UI) to the configured destination, in the same way as a button
// scan: same file format, OCR when enabled for button scans, and kept in
// FallbackDir/unsent when delivery fails.
func DeliverPages(pages []vens.Page, cfg vens.ScanConfig, s config.Settings, ocrEngine *ndlocr.Engine) error {
	if _, err := Destination(s); err != nil {
		return err
	}
	if len(pages) == 0 {
		return fmt.Errorf("no pages to send")
	}
	if !s.OCRForButtonScan {
		ocrEngine = nil
	}
	files, err := buildOutputs(pages, cfg, s.Format, ocrEngine, time.Now())
	if err != nil {
		return err
	}
	switch s.SaveType {
	case "local":
		err = deliverLocal(files, s.SavePath)
	case "ftp":
		err = deliverFTP(files, s)
	case "paperless":
		err = deliverPaperless(files, s)
	}
	if err != nil {
		return err
	}
	slog.Info("scanned pages sent", "destination", s.SaveType, "pages", len(pages), "files", len(files))
	return nil
}

func uploadToPaperless(baseURL, token, filename string, data []byte) error {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("document", filename)
	if err != nil {
		return fmt.Errorf("create form file: %w", err)
	}
	if _, err := io.Copy(part, bytes.NewReader(data)); err != nil {
		return fmt.Errorf("write form data: %w", err)
	}
	writer.Close()

	url := baseURL + "/api/documents/post_document/"
	req, err := http.NewRequest("POST", url, &body)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Token "+token)

	// Redirects are not followed: the token must only reach the configured
	// Paperless address.
	client := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("HTTP request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}
