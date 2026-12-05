package scanner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/mzyy94/airscap/internal/ssnr"
	"github.com/mzyy94/airscap/internal/vens"
)

// The iX1500 speaks the "ssNR" protocol (package ssnr). The Scanner keeps
// its API; these helpers route calls to an ssnr.Device when discovery
// reported an ssNR scanner. The iX500 (VENS) path is unchanged.

// Page post-processing for the iX1500, set from main.
var (
	// IX1500Rotate180 turns pages by 180°. ScanSnack saw upside-down pages;
	// in the first AirScap test the pages came upright, so it is off by default.
	IX1500Rotate180 = false
	// IX1500AutoRotate turns pages whose text is upside down (180° only).
	// Off by default; set from AIRSCAP_IX1500_AUTOROTATE.
	IX1500AutoRotate = false
	// IX1500RawDir, when set, keeps each page as the scanner sent it there
	// (for tuning cropping and turning). Off by default: scans can be
	// private. Set from AIRSCAP_IX1500_RAW_DIR.
	IX1500RawDir = ""
	// IX1500Crop crops pages to the paper (the scanner sends the whole scan area).
	IX1500Crop = true
	// IX1500Deskew straightens pages that went in crooked (before cropping).
	IX1500Deskew = true
	// IX1500Claim lets AirScap add itself as a user on the scanner when it is
	// not one yet. That writes to the scanner; set from AIRSCAP_IX1500_CLAIM.
	IX1500Claim = false
	// IX1500BackupDir receives a copy of the scanner's user list before a claim.
	IX1500BackupDir = ""
)

var errSSNRNoESCL = errors.New("AirScan/eSCL scanning is not supported for the iX1500 yet; use the web UI or the scanner's touch panel")

// UseSSNRIdentity sets the host identity used for ssNR scanners (iX1500).
// The scanner only accepts a host whose ID is the user selected on its
// touch panel.
func (s *Scanner) UseSSNRIdentity(id ssnr.Identity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ssnrIdent = &id
}

// Format is the protocol the scanner announced at discovery ("VENS" or
// "ssNR"), or "" before the first discovery. It stays known while offline.
func (s *Scanner) Format() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.format
}

func (s *Scanner) isSSNR() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.format == "ssNR" && s.ix != nil
}

// UseSSNRBorrowedIdentity marks the identity as an existing user taken from
// elsewhere (ScanSnap Home); AirScap never claims with it.
func (s *Scanner) UseSSNRBorrowedIdentity(id ssnr.Identity) {
	s.UseSSNRIdentity(id)
	s.mu.Lock()
	s.ssnrBorrowed = true
	s.mu.Unlock()
}

var lastSelectHint time.Time

func (s *Scanner) logSelectHint(err error) {
	if time.Since(lastSelectHint) < 5*time.Minute {
		slog.Debug("iX1500 waiting for panel selection", "err", err)
		return
	}
	lastSelectHint = time.Now()
	slog.Warn("iX1500: waiting until this user is selected on the touch panel", "err", err)
}

func backupUsers(b []byte) {
	if IX1500BackupDir == "" {
		return
	}
	path := filepath.Join(IX1500BackupDir, "ix1500-users-backup-"+time.Now().Format("20060102-150405")+".json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		slog.Warn("could not save the scanner's user list", "err", err)
		return
	}
	slog.Info("saved the scanner's user list before changing it", "path", path)
}

func (s *Scanner) connectSSNR(ctx context.Context) error {
	s.mu.Lock()
	if s.ix == nil {
		if s.ssnrIdent == nil {
			s.mu.Unlock()
			s.blockRetry("no identity configured for the iX1500")
			return errors.New("iX1500 found, but no host identity is configured (AIRSCAP_HOST_ID and AIRSCAP_USER_ID)")
		}
		s.ix = ssnr.NewDevice(s.host, *s.ssnrIdent)
		s.ix.AllowClaim = IX1500Claim && !s.ssnrBorrowed
		s.ix.Borrowed = s.ssnrBorrowed
		s.ix.Backup = backupUsers
		if s.name == "" {
			s.name = "ScanSnap iX1500"
		}
		s.deviceName = "ScanSnap iX1500"
	}
	ix := s.ix
	s.mu.Unlock()

	s.mu.Lock()
	retrying := s.reconnFailures > 0
	s.mu.Unlock()
	level := slog.LevelInfo
	if retrying {
		level = slog.LevelDebug
	}
	slog.Log(ctx, level, "connecting to iX1500", "host", s.host, "user", ix.Identity().Name)
	if err := ix.Connect(ctx); err != nil {
		var rej *ssnr.RegisterError
		switch {
		case errors.Is(err, ssnr.ErrOtherUserSelected):
			// Only read-only commands were sent; check again on the next round.
			s.logSelectHint(err)
			return fmt.Errorf("iX1500: %w", err)
		case errors.Is(err, ssnr.ErrClaimFailed):
			s.blockRetry(err.Error() + "; restart AirScap to try again")
		case errors.Is(err, ssnr.ErrNotAUser):
			s.blockRetry("this host is not a user on the scanner; set AIRSCAP_IX1500_CLAIM=true to add it, or use AIRSCAP_HOST_ID and AIRSCAP_USER_ID")
		case errors.Is(err, ssnr.ErrNotSelected):
			s.blockRetry("the user of this host ID is not selected on the touch panel (RESERVE -7)")
		case errors.Is(err, ssnr.ErrPairingMode):
			s.blockRetry("the scanner refuses network registration (RESERVE -4): a USB cable is attached, or it is stuck in pairing mode; unplug the cable or switch it off and on")
		case errors.As(err, &rej):
			s.blockRetry(err.Error())
		}
		return fmt.Errorf("iX1500: %w", err)
	}
	s.mu.Lock()
	s.connected = true
	s.mu.Unlock()
	slog.Info("connected to scanner", "host", s.host, "name", s.Name(), "protocol", "ssNR")
	return nil
}

// ssnrSettings maps AirScap's scan config to iX1500 settings. Verified
// against captures: gray/150 and color/600; color/300 accepted live.
func ssnrSettings(cfg vens.ScanConfig) ssnr.Settings {
	st := ssnr.Settings{Color: cfg.ColorMode != vens.ColorGray && cfg.ColorMode != vens.ColorBW, Duplex: cfg.Duplex, DPI: 300}
	switch cfg.Quality {
	case vens.QualityNormal:
		st.DPI = 150
	case vens.QualityExcellent:
		st.DPI = 600
	}
	return st
}

func (s *Scanner) scanSSNR(cfg vens.ScanConfig, onPage func(vens.Page)) ([]vens.Page, error) {
	st := ssnrSettings(cfg)
	gray := !st.Color
	if gray && st.DPI != 150 {
		// Only gray/150 is known to give gray from the scanner. At 300 dpi
		// the gray block still gave colour, and larger and slower JPEGs
		// than the colour block; so scan in colour and convert.
		st.Color = true
	}
	slog.Info("starting iX1500 scan", "color", st.Color, "gray_output", gray, "dpi", st.DPI, "duplex", st.Duplex)
	var pages []vens.Page
	sheet := 0
	err := s.ix.Scan(st, func(sh ssnr.Sheet) error {
		sides := [][]byte{sh.Front, sh.Back}
		for i, img := range sides {
			if len(img) > 0 {
				sides[i] = ssnr.FixJPEGHeight(img, int(sh.Info.Height))
				keepRaw(sides[i], sheet, i)
			}
		}
		// Both sides at once: with auto-rotation an unclear side follows the
		// other side of the sheet.
		processed := ssnr.ProcessSheet(sides, ssnr.PageOptions{Crop: IX1500Crop, Deskew: IX1500Deskew, Gray: gray,
			Rotate180: IX1500Rotate180, AutoRotate: IX1500AutoRotate, DPI: st.DPI, Quality: 90})
		for side, img := range sides {
			if len(img) == 0 {
				continue
			}
			pp := processed[side]
			out, w, h := pp.JPEG, pp.Width, pp.Height
			if pp.Err != nil {
				slog.Warn("could not process page, keeping it as delivered", "err", pp.Err)
				out, w, h = img, 0, 0
			}
			// Both sides: a sheet fed the wrong way round has its blank side
			// in front (seen live), and ScanSnap Home drops blank pages on
			// either side too.
			if cfg.BlankPageRemoval {
				blank, ink := ssnr.IsBlankJPEG(out, st.DPI)
				slog.Debug("iX1500 blank check", "sheet", sheet, "side", side, "ink_fraction", ink, "blank", blank)
				if blank {
					slog.Info("dropping blank page", "sheet", sheet, "side", side, "ink_fraction", ink)
					continue
				}
			}
			p := vens.Page{Sheet: sheet, Side: side, JPEG: out,
				PixelSize: &vens.PixelSizeInfo{XPixels: w, YPixels: h, XRes: st.DPI, YRes: st.DPI}}
			pages = append(pages, p)
			if onPage != nil {
				onPage(p)
			}
		}
		sheet++
		return nil
	})
	if errors.Is(err, ssnr.ErrNoPaper) {
		return pages, &vens.ScanError{Kind: vens.ScanErrNoPaper, Msg: "no paper in the feeder"}
	}
	var se *ssnr.ScsiError
	if errors.As(err, &se) && se.Sense != nil && se.Sense.MediumError() == "paper jam" {
		return pages, &vens.ScanError{Kind: vens.ScanErrPaperJam, Msg: err.Error()}
	}
	if err != nil {
		slog.Warn("iX1500 scan error", "err", err, "pages_so_far", len(pages))
		return pages, err
	}
	slog.Info("scan complete", "pages", len(pages))
	return pages, nil
}

func (s *Scanner) adfStatusSSNR() (*vens.ADFStatus, error) {
	c2 := s.ix.Status()
	if c2 == nil {
		return nil, errors.New("no status from the iX1500 yet")
	}
	return &vens.ADFStatus{HasPaper: !ssnr.FeederEmpty(c2)}, nil
}

// keepRaw saves a page as delivered by the scanner in IX1500RawDir.
func keepRaw(b []byte, sheet, side int) {
	if IX1500RawDir == "" {
		return
	}
	if err := os.MkdirAll(IX1500RawDir, 0o700); err != nil {
		slog.Warn("could not create raw page folder", "dir", IX1500RawDir, "err", err)
		return
	}
	name := fmt.Sprintf("%s-sheet%02d-%s.jpg", time.Now().Format("20060102-150405"), sheet+1, [2]string{"front", "back"}[side])
	if err := os.WriteFile(filepath.Join(IX1500RawDir, name), b, 0o600); err != nil {
		slog.Warn("could not keep raw page", "err", err)
		return
	}
	slog.Info("raw page kept", "file", name)
}
