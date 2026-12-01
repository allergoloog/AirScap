package scanner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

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
	// IX1500Crop crops pages to the paper (the scanner sends the whole scan area).
	IX1500Crop = true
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

func (s *Scanner) isSSNR() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.format == "ssNR" && s.ix != nil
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
		if s.name == "" {
			s.name = "ScanSnap iX1500"
		}
		s.deviceName = "ScanSnap iX1500"
	}
	ix := s.ix
	s.mu.Unlock()

	slog.Info("connecting to iX1500", "host", s.host, "user", ix.Identity().Name)
	if err := ix.Connect(ctx); err != nil {
		var rej *ssnr.RegisterError
		switch {
		case errors.Is(err, ssnr.ErrNotSelected):
			s.blockRetry("the user of this host ID is not selected on the touch panel (RESERVE -7)")
		case errors.Is(err, ssnr.ErrPairingMode):
			s.blockRetry("the scanner is in pairing mode (RESERVE -4); switch it off and on")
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
	if cfg.Quality == vens.QualityNormal {
		st.DPI = 150
	}
	return st
}

func (s *Scanner) scanSSNR(cfg vens.ScanConfig, onPage func(vens.Page)) ([]vens.Page, error) {
	st := ssnrSettings(cfg)
	slog.Info("starting iX1500 scan", "color", st.Color, "dpi", st.DPI, "duplex", st.Duplex)
	var pages []vens.Page
	sheet := 0
	err := s.ix.Scan(st, func(sh ssnr.Sheet) error {
		for side, img := range [][]byte{sh.Front, sh.Back} {
			if len(img) == 0 {
				continue
			}
			out, w, h, err := ssnr.ProcessPage(img, ssnr.PageOptions{Crop: IX1500Crop, Rotate180: IX1500Rotate180, Quality: 90})
			if err != nil {
				slog.Warn("could not process page, keeping it as delivered", "err", err)
				out, w, h = img, 0, 0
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
