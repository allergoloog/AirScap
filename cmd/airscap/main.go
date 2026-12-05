package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/OpenPrinting/go-mfp/proto/escl"
	"github.com/OpenPrinting/go-mfp/transport"
	"github.com/OpenPrinting/go-mfp/util/optional"
	"github.com/grandcat/zeroconf"

	"github.com/mzyy94/airscap/internal/config"
	"github.com/mzyy94/airscap/internal/httpsec"
	"github.com/mzyy94/airscap/internal/scanner"
	"github.com/mzyy94/airscap/internal/ssnr"
	"github.com/mzyy94/airscap/internal/vens"
	"github.com/mzyy94/airscap/internal/webui"
	"github.com/mzyy94/airscap/ndlocr"
)

// Version is set at build time via -ldflags "-X main.version=..."
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	os.Exit(run())
}

// healthcheck asks the running AirScap for /healthz (Docker HEALTHCHECK). It
// uses the same listen address settings as the server, so it also works
// when AIRSCAP_LISTEN_ADDR binds to one LAN address.
func healthcheck() int {
	addr := listenAddress(os.Getenv("AIRSCAP_LISTEN_ADDR"), envInt("AIRSCAP_LISTEN_PORT", 8080))
	host, port, _ := net.SplitHostPort(addr)
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, resp.Status)
		return 1
	}
	return 0
}

// discoverUntilFound keeps looking for the scanner until it answers or ctx
// ends. A scanner that is switched off is normal, so AirScap waits for it
// in this process instead of exiting: exiting made Docker restart the
// container every 30 seconds for as long as the scanner was off. Packets go
// out every vens.DiscoveryInterval. Only the first failed attempt is logged
// as a warning, later ones at debug level.
func discoverUntilFound(ctx context.Context, opts vens.DiscoveryOptions) (*vens.DeviceInfo, error) {
	for attempt := 1; ; attempt++ {
		if attempt == 1 {
			slog.Info("discovering scanner...", "every", vens.DiscoveryInterval)
		} else {
			slog.Debug("discovering scanner...", "attempt", attempt)
		}
		info, err := vens.FindScanner(ctx, opts)
		if err == nil {
			return info, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt == 1 {
			slog.Warn("scanner not found; is it switched on? AirScap keeps trying", "err", err)
		} else {
			slog.Debug("scanner still not found", "attempt", attempt, "err", err)
		}
	}
}

// run is the program; it returns the exit code, so that its deferred
// clean-up (closing the scanner session, mDNS, OCR) also runs on errors.
func run() int {
	logLevel := parseLogLevel(envStr("AIRSCAP_LOG_LEVEL", "info"))
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel})))
	vens.DiscoveryInterval = envDuration("AIRSCAP_DISCOVERY_INTERVAL", vens.DiscoveryInterval)

	// Parse configuration from environment variables
	scannerIP := os.Getenv("AIRSCAP_SCANNER_IP")
	password := os.Getenv("AIRSCAP_PASSWORD")
	passwordFile := os.Getenv("AIRSCAP_PASSWORD_FILE")
	listenPort := envInt("AIRSCAP_LISTEN_PORT", 8080)
	// AIRSCAP_LISTEN_ADDR binds the HTTP server to one address (for example
	// a LAN IP), with or without a port; the default is all addresses.
	listenAddr := listenAddress(os.Getenv("AIRSCAP_LISTEN_ADDR"), listenPort)
	deviceName := os.Getenv("AIRSCAP_DEVICE_NAME")
	dataDir := envStr("AIRSCAP_DATA_DIR", os.Getenv("STATE_DIRECTORY"))

	// Resolve password
	if password == "" && passwordFile != "" {
		data, err := os.ReadFile(passwordFile)
		if err != nil {
			slog.Error("failed to read password file", "path", passwordFile, "err", err)
			return 1
		}
		password = strings.TrimSpace(string(data))
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if scannerIP == "" {
		slog.Warn("AIRSCAP_SCANNER_IP is not set: the scanner is found by broadcast, and any device on the network could answer in its place; set the scanner's fixed IP address")
	}

	// With a fixed IP and no password, the serial number saved at an earlier
	// start is enough: AirScap then starts without waiting for the scanner
	// (it may be switched off) and connects when it comes on.
	var saved scannerCache
	var useSaved bool
	if password == "" {
		saved, useSaved = loadScannerCache(dataDir, scannerIP)
	}
	if useSaved {
		password = vens.PasswordFromSerial(saved.Serial)
		slog.Info("scanner password derived from the saved serial number; not waiting for the scanner", "ip", scannerIP)
	} else if scannerIP == "" || password == "" {
		// Discover scanner if IP not specified, or if password is empty (need serial)
		derived := password == ""
		opts := vens.DiscoveryOptions{Timeout: 30 * time.Second, ScannerIP: scannerIP}
		info, err := discoverUntilFound(ctx, opts)
		if err != nil {
			// Only reached when AirScap is being stopped.
			slog.Info("stopped while waiting for the scanner", "err", err)
			return 0
		}
		if scannerIP == "" {
			scannerIP = info.DeviceIP
		}
		slog.Info("scanner found", "ip", scannerIP, "name", info.Name, "serial", info.Serial)

		// Derive password from serial if not explicitly set
		if password == "" {
			password = vens.PasswordFromSerial(info.Serial)
			slog.Info("scanner password derived from the serial number")
		}
		if derived {
			if err := saveScannerCache(dataDir, scannerCache{IP: scannerIP, Serial: info.Serial, Name: info.Name}); err != nil {
				slog.Warn("cannot save the scanner details; the next start waits for the scanner again", "err", err)
			}
		}
	}

	// Compute identity from password
	identity, err := vens.ComputeIdentity(password)
	if err != nil {
		slog.Error("failed to compute identity", "err", err)
		return 1
	}

	// Create and connect scanner
	sc := scanner.New(scannerIP, vens.DefaultDataPort, vens.DefaultControlPort, identity)
	scanner.IX1500Rotate180 = envStr("AIRSCAP_IX1500_ROTATE", "0") == "180"
	scanner.IX1500Crop = envStr("AIRSCAP_IX1500_CROP", "true") != "false"
	scanner.IX1500Deskew = envStr("AIRSCAP_IX1500_DESKEW", "true") != "false"
	scanner.IX1500AutoRotate = envStr("AIRSCAP_IX1500_AUTOROTATE", "false") == "true"
	scanner.IX1500RawDir = os.Getenv("AIRSCAP_IX1500_RAW_DIR")
	ssnr.PollInterval = envDuration("AIRSCAP_IX1500_POLL", ssnr.PollInterval)
	ssnr.HeartbeatInterval = envDuration("AIRSCAP_IX1500_HEARTBEAT", ssnr.HeartbeatInterval)
	scanner.IX1500Claim = envStr("AIRSCAP_IX1500_CLAIM", "false") == "true"
	scanner.IX1500BackupDir = dataDir
	if id, borrowed, err := ssnrIdentity(scannerIP, dataDir); err != nil {
		slog.Error("invalid iX1500 identity settings", "err", err)
		return 1
	} else if borrowed {
		sc.UseSSNRBorrowedIdentity(id)
	} else {
		sc.UseSSNRIdentity(id)
	}
	if err := sc.Connect(ctx); err != nil {
		slog.Warn("initial scanner connection failed, will retry in background", "err", err)
	}
	defer sc.Disconnect()

	// Start reconnection loop (health check + auto-reconnect)
	sc.StartReconnectLoop(ctx)
	defer sc.StopReconnectLoop()

	// A password from a saved serial is only right if the same scanner
	// still answers at this IP; if not, start again with the new serial.
	var scannerChanged atomic.Bool
	if useSaved {
		go watchSavedSerial(ctx, sc.Serial, dataDir, saved, func() {
			scannerChanged.Store(true)
			cancel()
		})
	}

	// Use discovered device name if not explicitly set
	if deviceName == "" {
		deviceName = sc.Name()
	}
	if deviceName == "" && useSaved {
		deviceName = saved.Name
	}
	if deviceName == "" {
		deviceName = "ScanSnap"
	}

	// Initialize settings store
	var settingsStore *config.Store
	if dataDir != "" {
		var err error
		settingsStore, err = config.NewStore(dataDir)
		if err != nil {
			slog.Error("failed to create settings store", "dataDir", dataDir, "err", err)
			return 1
		}
		slog.Info("settings store initialized", "path", dataDir)
		// Button scans that cannot be delivered are kept here instead of lost.
		scanner.FallbackDir = dataDir
	} else {
		settingsStore = config.NewMemoryStore()
		slog.Info("settings store initialized (memory-only, set AIRSCAP_DATA_DIR to persist)")
	}

	// Saved scans may only go to these folders, so that the web UI cannot be
	// used to write files elsewhere in the container.
	if v := os.Getenv("AIRSCAP_SAVE_ROOTS"); v != "" {
		config.SaveRoots = filepath.SplitList(strings.ReplaceAll(v, ",", string(filepath.ListSeparator)))
	} else {
		config.SaveRoots = []string{"/scans"}
		if dataDir != "" {
			config.SaveRoots = append(config.SaveRoots, dataDir)
		}
	}
	if p := settingsStore.Get().SavePath; p != "" {
		if err := config.CheckSavePath(p); err != nil {
			slog.Warn("the saved scan folder is not allowed; button scans to a folder will be kept in unsent until it is changed", "err", err, "allowed", config.SaveRoots)
		}
	}

	// Initialize OCR engine (optional)
	var ocrEngine *ndlocr.Engine
	if modelDir := os.Getenv("AIRSCAP_OCR_MODEL_DIR"); modelDir != "" {
		ocrDevice := envStr("AIRSCAP_OCR_DEVICE", "cpu")
		if err := ndlocr.CheckModels(modelDir); err != nil {
			slog.Warn("OCR model check failed, OCR disabled", "err", err)
		} else {
			engine, err := ndlocr.NewEngine(ndlocr.Config{
				ModelDir:    modelDir,
				Device:      ocrDevice,
				RuntimePath: findRuntimeLib(),
			})
			if err != nil {
				slog.Warn("OCR engine initialization failed, OCR disabled", "err", err)
			} else {
				ocrEngine = engine
				slog.Info("OCR engine initialized", "modelDir", modelDir, "device", ocrDevice)
			}
		}
	}
	if ocrEngine != nil {
		defer ocrEngine.Close()
	}

	// Create eSCL adapter
	adapter := scanner.NewESCLAdapter(sc, listenPort, settingsStore, ocrEngine)

	// Scan job status (shared with WebUI)
	scanStatus := &scanner.ScanJobStatus{}

	// Button listener: trigger scan on physical button press.
	// Uses scanner.ScanGuard (deadline-based busy flag) so a stuck goroutine
	// or panic cannot permanently block subsequent scans.
	scanGuard := scanner.NewScanGuard(5 * time.Minute)
	// AirScan scans take the same guard, so they cannot collide with a
	// button scan or a web UI preview.
	adapter.SetScanGuard(scanGuard)
	onButtonPress := func() {
		if !scanGuard.TryAcquire() {
			slog.Warn("scan already in progress, ignoring button press")
			return
		}
		go func() {
			defer scanGuard.Release()
			s := settingsStore.Get()
			if s.SaveType == "none" || s.SaveType == "" {
				slog.Info("save type is 'none', ignoring button press")
				return
			}
			if s.SaveType == "local" && s.SavePath == "" {
				slog.Warn("save path not configured, ignoring button press")
				return
			}
			if s.SaveType == "ftp" && s.FTPHost == "" {
				slog.Warn("FTP host not configured, ignoring button press")
				return
			}
			if s.SaveType == "paperless" && s.PaperlessURL == "" {
				slog.Warn("Paperless-ngx URL not configured, ignoring button press")
				return
			}
			cfg := scanner.SettingsToScanConfig(s)
			scanStatus.SetScanning(true)
			// Pass OCR engine only when enabled for button scan
			var btnOCR *ndlocr.Engine
			if ocrEngine != nil && s.OCRForButtonScan {
				btnOCR = ocrEngine
			}
			var pages int
			var err error
			switch s.SaveType {
			case "local":
				pages, err = scanner.RunSaveJob(sc, cfg, s.Format, s.SavePath, btnOCR)
				scanStatus.SetResult(err, pages, s.SavePath)
			case "ftp":
				pages, err = scanner.RunFTPJob(sc, cfg, s.Format, s, btnOCR)
				scanStatus.SetResult(err, pages, s.FTPHost)
			case "paperless":
				pages, err = scanner.RunPaperlessJob(sc, cfg, s.Format, s, btnOCR)
				scanStatus.SetResult(err, pages, s.PaperlessURL)
			}
			if err != nil {
				slog.Error("button scan failed", "err", err)
			}
		}()
	}

	btnListener := scanner.NewButtonListener(onButtonPress)
	// Only the scanner may send scan-button notifications.
	btnListener.AllowFrom(sc.Host)
	if err := btnListener.Start(ctx); err != nil {
		slog.Warn("button listener failed to start", "err", err)
	}
	defer btnListener.Stop()

	// Create eSCL HTTP server (BasePath="" so it handles paths directly)
	esclServer := escl.NewAbstractServer(escl.AbstractServerOptions{
		Scanner:  adapter,
		BasePath: "",
		Hooks: escl.ServerHooks{
			OnHTTPRequest: func(query *transport.ServerQuery) {
				p := query.RequestURL().Path
				if query.RequestMethod() == "GET" && strings.HasSuffix(p, "/ScanImageInfo") {
					w, h, bpl := adapter.ImageInfo()
					if w == 0 {
						query.Reject(http.StatusServiceUnavailable, nil)
						return
					}
					jobURI := p[:len(p)-len("/ScanImageInfo")]
					info := escl.ScanImageInfo{
						JobURI:             jobURI,
						ActualWidth:        w,
						ActualHeight:       h,
						ActualBytesPerLine: bpl,
					}
					query.SendXML(http.StatusOK, escl.NsMap, info.ToXML())
				}
			},
			OnScannerCapabilitiesResponse: func(_ *transport.ServerQuery, caps *escl.ScannerCapabilities) *escl.ScannerCapabilities {
				if caps.ADF != nil {
					caps.ADF.ADFOptions = append(caps.ADF.ADFOptions, escl.DetectPaperLoaded)
				}
				caps.BlankPageDetectionAndRemoval = optional.New(true)
				return caps
			},
			OnScanJobsRequest: func(_ *transport.ServerQuery, ss *escl.ScanSettings) *escl.ScanSettings {
				adapter.SetBlankPageRemoval(ss.BlankPageDetectionAndRemoval == nil || *ss.BlankPageDetectionAndRemoval)
				return ss
			},
			OnScannerStatusResponse: func(_ *transport.ServerQuery, status *escl.ScannerStatus) *escl.ScannerStatus {
				state := adapter.ScannerState()
				status.State = state
				if state == escl.ScannerDown {
					return status
				}
				// Fix error job state: go-mfp uses JobCanceled+AbortedBySystem,
				// but eSCL spec requires JobAborted for fatal errors.
				// Also inject ImagesCompleted so macOS shows scan progress.
				pagesCompleted := adapter.PagesCompleted()
				for i := range status.Jobs {
					job := &status.Jobs[i]
					if job.JobState == escl.JobCanceled &&
						len(job.JobStateReasons) > 0 &&
						job.JobStateReasons[0] == escl.AbortedBySystem {
						job.JobState = escl.JobAborted
					}
					if job.JobState == escl.JobProcessing || job.JobState == escl.JobCompleted {
						job.ImagesCompleted = optional.New(pagesCompleted)
					}
				}
				// Query live ADF status for paper presence
				hasPaper, err := adapter.CheckADFStatus()
				if err != nil {
					slog.Warn("ADF status check failed", "err", err)
					// Still report cached ADF state (JAM, cover open, etc.)
					status.ADFState = optional.New(adapter.ADFState())
					return status
				}
				// Use error-aware ADF state; override with live paper status when no error
				adfState := adapter.ADFState()
				if adfState == escl.ScannerAdfLoaded || adfState == escl.ScannerAdfEmpty {
					if hasPaper {
						adfState = escl.ScannerAdfLoaded
					} else {
						adfState = escl.ScannerAdfEmpty
					}
				}
				status.ADFState = optional.New(adfState)
				return status
			},
		},
	})

	uiAuth, generated, err := httpsec.LoadAuth(os.Getenv, dataDir)
	if err != nil {
		slog.Error("web UI login settings", "err", err)
		return 1
	}
	switch {
	case uiAuth.Disabled:
		slog.Warn("web UI login is turned off (AIRSCAP_UI_AUTH=none); anyone who can reach the port can change the settings")
	case generated != "":
		slog.Warn("web UI password generated; log in with the user name and the password in this file, or set AIRSCAP_UI_PASSWORD", "user", uiAuth.User, "file", generated)
	case !uiAuth.Configured():
		slog.Error("web UI is closed: set AIRSCAP_UI_PASSWORD (or AIRSCAP_UI_PASSWORD_FILE), or AIRSCAP_DATA_DIR to generate one")
	}
	allowedHosts := splitList(os.Getenv("AIRSCAP_ALLOWED_HOSTS"))

	// eSCL request bodies are small XML documents (scan settings).
	esclHandler := httpsec.MaxBody(1<<20, esclServer)
	uiHandler := uiAuth.Middleware(httpsec.SameOrigin(httpsec.MaxBody(1<<20,
		http.StripPrefix("/ui", webui.NewHandler(sc, adapter, listenPort, settingsStore, scanStatus, version, scanGuard, ocrEngine)))))

	mux := http.NewServeMux()
	// Serve at /eSCL/ for clients using the rs TXT record (sane-airscan, macOS)
	mux.Handle("/eSCL/", http.StripPrefix("/eSCL", esclHandler))
	// Web UI for status and settings (login required)
	mux.Handle("/ui/", uiHandler)
	// A browser opening http://<host>:<port>/ lands on the web UI; eSCL
	// clients never request the bare root.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusFound)
	})
	// Also serve eSCL at root for clients that ignore rs (sane-escl)
	mux.Handle("/", esclHandler)

	// Health check for Docker: no login, no Host check, nothing revealed.
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok\n"))
	})
	root.Handle("/", httpsec.HostCheck(allowedHosts, mux))

	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           logMiddleware(root),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute, // preview scans run in the background; this covers large answers
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	// Start mDNS advertisement
	adminURL := fmt.Sprintf("http://%s:%d/ui/", vens.GetLocalIP(scannerIP), listenPort)
	mdnsServer, err := zeroconf.Register(
		deviceName,
		"_uscan._tcp",
		"local.",
		listenPort,
		[]string{
			"txtvers=1",
			"ty=" + deviceName,
			"adminurl=" + adminURL,
			"pdl=application/pdf,image/jpeg",
			"cs=color,grayscale,binary",
			"is=adf",
			"duplex=T",
			"rs=eSCL",
		},
		nil,
	)
	if err != nil {
		// Returning (not os.Exit) runs the deferred clean-up, such as
		// closing the scanner session.
		slog.Error("mDNS registration failed", "err", err)
		return 1
	}
	defer mdnsServer.Shutdown()
	slog.Info("mDNS registered", "name", deviceName, "service", "_uscan._tcp")

	// Start HTTP server
	var serveFailed atomic.Bool
	go func() {
		localIP := vens.GetLocalIP(sc.Host())
		hostPort := net.JoinHostPort(localIP, strconv.Itoa(listenPort))
		slog.Info("eSCL server starting", "addr", listenAddr, "escl", fmt.Sprintf("http://%s/eSCL", hostPort), "ui", fmt.Sprintf("http://%s/ui/", hostPort))
		if err := httpServer.ListenAndServe(); err != http.ErrServerClosed {
			slog.Error("HTTP server error", "err", err)
			serveFailed.Store(true)
			cancel()
		}
	}()

	// Wait for shutdown signal
	<-ctx.Done()
	slog.Info("shutting down...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		slog.Error("HTTP shutdown error", "err", err)
	}

	slog.Info("shutdown complete")
	if serveFailed.Load() || scannerChanged.Load() {
		return 1
	}
	return 0
}

// listenAddress turns AIRSCAP_LISTEN_ADDR into a listen address: empty means
// all addresses on port; a host or IP without a port gets port.
func listenAddress(v string, port int) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return fmt.Sprintf(":%d", port)
	}
	if _, _, err := net.SplitHostPort(v); err == nil {
		return v
	}
	return net.JoinHostPort(strings.Trim(v, "[]"), strconv.Itoa(port))
}

// splitList splits a comma- or space-separated list.
func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
}

func envStr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envDuration reads a duration such as "2s" or "500ms"; anything else, or
// a value outside 100 ms–25 s (under the 30 s keep-alive AirScap announces
// to the scanner), keeps the fallback.
func envDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 100*time.Millisecond || d > 25*time.Second {
		slog.Warn("ignoring invalid duration", "env", key, "value", v, "using", fallback)
		return fallback
	}
	return d
}

func envInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func parseLogLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func findRuntimeLib() string {
	if p := os.Getenv("ONNXRUNTIME_LIB"); p != "" {
		return p
	}
	var candidates []string
	switch runtime.GOOS {
	case "darwin":
		candidates = []string{
			"/opt/homebrew/lib/libonnxruntime.dylib",
			"/usr/local/lib/libonnxruntime.dylib",
		}
	case "linux":
		candidates = []string{
			"/usr/local/lib/libonnxruntime.so",
			"/usr/lib/libonnxruntime.so",
		}
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// responseRecorder captures the status code for logging.
type responseRecorder struct {
	http.ResponseWriter
	status int
}

func (r *responseRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &responseRecorder{ResponseWriter: w, status: 200}
		start := time.Now()
		next.ServeHTTP(rec, r)
		// A passing Docker healthcheck comes every 30 s and says nothing
		// new; log it at debug level. A failing one stays visible.
		level := slog.LevelInfo
		if r.URL.Path == "/healthz" && rec.status == http.StatusOK {
			level = slog.LevelDebug
		}
		slog.Log(r.Context(), level, "http",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"remote", r.RemoteAddr,
			"duration", time.Since(start).Round(time.Millisecond),
		)
	})
}

// ssnrIdentity returns the host identity for an iX1500 (ssNR protocol).
// With AIRSCAP_HOST_ID and AIRSCAP_USER_ID, AirScap uses an existing user
// from the scanner, such as the ScanSnap Home user (registry values
// SingleModeID and UserID under HKCU\Software\PFU\ScanSnap Home). Without
// them it keeps its own identity in the data directory; with
// AIRSCAP_IX1500_CLAIM=true it adds that identity to the scanner as a user
// (name AIRSCAP_IX1500_NAME, default "AirScap"), to be selected on the panel.
func ssnrIdentity(scannerIP, dataDir string) (ssnr.Identity, bool, error) {
	var mac [6]byte
	if ip, err := ssnr.LocalIPFor(scannerIP); err == nil {
		if m, err := ssnr.LocalMAC(ip); err == nil {
			mac = m
		}
	}
	hostID, userID := os.Getenv("AIRSCAP_HOST_ID"), os.Getenv("AIRSCAP_USER_ID")
	if hostID != "" || userID != "" {
		hid, err := ssnr.ParseHostID(hostID)
		if err != nil {
			return ssnr.Identity{}, false, fmt.Errorf("AIRSCAP_HOST_ID: %w", err)
		}
		uid, err := ssnr.ParseUserID(userID)
		if err != nil {
			return ssnr.Identity{}, false, fmt.Errorf("AIRSCAP_USER_ID: %w", err)
		}
		if mac == ([6]byte{}) {
			mac = [6]byte{0x02, 0, 0, 0, 0, 1}
		}
		slog.Info("iX1500: using the configured existing scanner user")
		return ssnr.Identity{Name: "AirScap", HostID: hid, UserID: uid, MAC: mac, HostPort: ssnr.DefaultHostPort}, true, nil
	}
	name := envStr("AIRSCAP_IX1500_NAME", "AirScap")
	if dataDir == "" {
		// Not in a shared temporary directory: other users could read or
		// replace it. Without a data directory the identity lasts until the
		// next start, which is fine for connecting but not for a claim (a
		// new user on the scanner at every start).
		slog.Warn("iX1500: AIRSCAP_DATA_DIR is not set; using a temporary identity until the next start")
		if scanner.IX1500Claim {
			slog.Error("iX1500: AIRSCAP_IX1500_CLAIM needs AIRSCAP_DATA_DIR; not adding a user")
			scanner.IX1500Claim = false
		}
		id, err := ssnr.NewIdentity(name, mac)
		return id, false, err
	}
	id, err := ssnr.LoadOrCreateIdentity(filepath.Join(dataDir, "ssnr-identity.json"), name, mac)
	return id, false, err
}
