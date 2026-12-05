> **Fork by allergoloog** of [mzyy94/AirScap](https://github.com/mzyy94/AirScap). Adds:
> - **ScanSnap iX1500 support** (experimental): the iX1500's own Wi-Fi protocol ("ssNR"), scanning from the web UI and from the scanner's touch panel to a folder, FTP or Paperless-ngx. See [ScanSnap iX1500](#scansnap-ix1500).
> - A Docker image (`ghcr.io/allergoloog/airscap`) and a Portainer stack ([PORTAINER.md](PORTAINER.md), in Dutch).
> - A redesigned web UI in English and Dutch, a Paperless-ngx connection test, atomic file writes, and a fix for scans being reported as failed after the last page (upstream issue #1).

<h2 align="center">AirScap</h2>

<h3 align="center">AirScan bridge for Wi-Fi ScanSnap scanners (iX500, iX1500)</h3>

<p align="center">
  <a href="https://github.com/allergoloog/AirScap/actions/workflows/test.yml"><img src="https://github.com/allergoloog/AirScap/actions/workflows/test.yml/badge.svg?branch=master" alt="CI"></a>
  <a href="https://github.com/allergoloog/AirScap/pkgs/container/airscap"><img src="https://img.shields.io/badge/docker-ghcr.io%2Fallergoloog%2Fairscap-blue" alt="Docker image"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/mzyy94/airscap" alt="License"></a>
</p>

<p align="center">
  <a href="#installation">Installation</a>&ensp;&bull;&ensp;
  <a href="#scansnap-ix1500">iX1500</a>&ensp;&bull;&ensp;
  <a href="#quick-start">Quick Start</a>&ensp;&bull;&ensp;
  <a href="#web-ui">Web UI</a>&ensp;&bull;&ensp;
  <a href="#configuration">Configuration</a>&ensp;&bull;&ensp;
  <a href="#ocr-tool">OCR</a>&ensp;&bull;&ensp;
  <a href="protocol.en.md">Protocol Docs</a>
</p>

---

## What is AirScap?

The **ScanSnap Connect Application** that enabled Wi-Fi scanning for the iX500 has been discontinued. The currently available ScanSnap Home does not support the iX500, leaving no way to scan over Wi-Fi. AirScap is a protocol bridge that brings legacy ScanSnap scanners including the iX500 back to life by making them AirScan-compatible.

It natively implements the proprietary **VENS** protocol used by ScanSnap iX500 over Wi-Fi in Go, and exposes it as a standard **eSCL (AirScan)** network scanner. This fork also speaks **ssNR**, the protocol of the ScanSnap iX1500, so an iX1500 can scan to a folder or Paperless-ngx without ScanSnap Home.

| Platform | Client |
|----------|--------|
| **macOS** | Image Capture, Preview |
| **Linux** | SANE (`sane-airscan`), scanservjs |
| **Windows** | Windows Scan (WSD) |

## Architecture

```mermaid
flowchart TB
    A[macOS Image Capture] & B[Linux SANE] & C[Windows Scan]

    subgraph airscap["AirScap"]
        E[eSCL Server] --- F[mDNS _uscan] --- G["Web UI (:8080)"]
    end

    A & B & C -- "eSCL (HTTP)" --> airscap
    airscap -- "VENS (UDP/TCP)" <--> S[ScanSnap iX500]
    airscap -- "ssNR (UDP/TCP)" <--> T[ScanSnap iX1500]
```

## Features

- **Driver-free scanning** &mdash; Works with any eSCL/AirScan client out of the box
- **Zero configuration** &mdash; Auto-discovers ScanSnap on the network and connects
- **Versatile scanning** &mdash; Color / grayscale / B&W, duplex, PDF / JPEG / TIFF output, JPEG quality control, blank page removal, bleed-through reduction
- **Physical button support** &mdash; Press the scanner button (iX500) or Scan on the touch panel (iX1500) to trigger a scan job. Save to local folder / FTP / [Paperless-ngx] from your choice
- **Web UI** &mdash; Configure settings, test the Paperless-ngx connection and monitor status from your browser (English / Dutch)
- **Single binary** &mdash; Pure Go, no CGO required, cross-compilable. Ships with a systemd service unit
- **OCR support** &mdash; Built-in Japanese OCR engine generates searchable PDFs directly during scanning. Also includes a standalone `ndlocr-pdf` command

[Paperless-ngx]: https://github.com/paperless-ngx/paperless-ngx

## Tested Environment

Development and testing were done with a **ScanSnap iX500** and **macOS Image Capture**. Other ScanSnap models using the same VENS protocol may work but have not been tested. Compatibility with other client software (SANE, Windows Scan, etc.) is not guaranteed.

The **ScanSnap iX1500** (firmware 0W00) was tested in this fork from the touch panel to Paperless-ngx, in a Docker container on a NAS. See [ScanSnap iX1500](#scansnap-ix1500) for what works.

> [!TIP]
> **Using USB on Linux?** The standard SANE driver [`sane-epjitsu`](http://www.sane-project.org/man/sane-epjitsu.5.html) supports the ScanSnap iX500 over USB. AirScap is designed for Wi-Fi scanning only &mdash; if you have a USB connection, use the SANE driver instead.

## Installation

### Docker / Portainer

```bash
docker run -d --name airscap --network host --restart unless-stopped \
  -e AIRSCAP_SCANNER_IP=192.168.1.50 -e AIRSCAP_DATA_DIR=/data \
  -v airscap-data:/data -v /path/to/scans:/scans \
  ghcr.io/allergoloog/airscap:latest
```

Host networking is required (UDP discovery, button notifications and mDNS). The container runs as uid/gid 10001; with the stack, set `PUID`/`PGID` to the owner of your data and scans folders instead (see `ls -ln`), or give the folders to 10001. A ready-made stack is in [docker-compose.yml](docker-compose.yml); [PORTAINER.md](PORTAINER.md) explains it step by step (Dutch). Keep AirScap on your LAN: the web UI has a login, but the AirScan endpoint has none.

### From Release (Debian/Ubuntu)

Download the `.deb` package from the [Releases](https://github.com/mzyy94/airscap/releases) page:

```bash
# Download the latest release
curl -LO https://github.com/mzyy94/airscap/releases/latest/download/airscap_amd64.deb

# Install
sudo dpkg -i airscap_amd64.deb

# Edit configuration
sudo vi /etc/airscap/env

# Start the service
sudo systemctl enable --now airscap
```

The deb package includes the binary, systemd service unit, and default configuration.

### From Source

Requires Go 1.25+.

```bash
git clone https://github.com/mzyy94/airscap.git
cd airscap
go mod vendor
CGO_ENABLED=0 go build -mod=vendor -overlay=build/overlay.json -o airscap ./cmd/airscap/
```

> [!NOTE]
> If CGO is available (libjpeg / libpng installed), you can build without vendor or overlay:
> ```bash
> go build -o airscap ./cmd/airscap/
> ```

### systemd (manual)

```bash
sudo cp airscap /usr/local/bin/
sudo cp dist/airscap.service /etc/systemd/system/
sudo mkdir -p /etc/airscap
sudo cp dist/env.example /etc/airscap/env
sudo vi /etc/airscap/env

sudo systemctl daemon-reload
sudo systemctl enable --now airscap
```

## Quick Start

```bash
# Auto-discover scanner, auto-derive password from serial number
./airscap

# Or specify password explicitly
AIRSCAP_PASSWORD=0700 ./airscap

# Specify scanner IP directly
AIRSCAP_PASSWORD=0700 AIRSCAP_SCANNER_IP=192.168.1.100 ./airscap
```

Once running, AirScap will:

1. Discover your ScanSnap on the local network (or connect to the specified IP)
2. Pair using the scanner password
3. Start an eSCL server on port 8080
4. Register via mDNS so clients discover it automatically
5. Serve a Web UI at `http://localhost:8080/ui/`

> [!IMPORTANT]
> AirScap cannot perform the initial Wi-Fi setup of the scanner (connecting it to an access point).
> Use the ScanSnap setup tool or the WPS button to connect the scanner to your network beforehand.

## ScanSnap iX1500

The iX1500 does not use VENS but its own protocol ("ssNR"). AirScap detects this automatically and switches to its iX1500 client (package `internal/ssnr`).

**How it works.** The iX1500 can keep a list of users (computers) and then only works with the user selected on its touch panel. AirScap handles the usual cases on its own:

1. **No users registered (default, no setup).** ScanSnap Home for Windows in single mode leaves the scanner's user list empty. AirScap then connects with its own identity (created once and saved in the data directory) and takes over the user ID that owns the scanner's profiles, read from the scanner itself. Nothing is written to the scanner and nothing has to be copied from Windows.
2. **Users registered.** If the scanner does have users, set `AIRSCAP_IX1500_CLAIM=true`: AirScap adds itself as user "AirScap" with one profile. Existing users and profiles stay as they are; a copy of the list is saved in the data directory first. Then select **AirScap** on the touch panel. *This writes to the scanner.*
3. **Borrow the ScanSnap Home user.** Set `AIRSCAP_HOST_ID` and `AIRSCAP_USER_ID` to the values `SingleModeID` and `UserID` from the Windows registry key `HKCU\Software\PFU\ScanSnap Home`. Nothing is written to the scanner.

Then put paper in and press Scan on the touch panel: AirScap scans and saves the result as configured in the web UI (folder, FTP or Paperless-ngx). "Scan and preview" in the web UI shows the pages first; from the preview they can be downloaded or sent to the same destination.

**Status**

| | |
|---|---|
| Connect with an own identity (empty user list) | tested |
| Connect with the ScanSnap Home user | tested |
| Scan from the touch panel to Paperless-ngx (color, 300 dpi, duplex, several sheets) | tested |
| Drop blank pages (also with a fold line), crop to the paper (also off-white or creased paper), straighten crooked pages | tested |
| Turn upside-down pages automatically (`AIRSCAP_IX1500_AUTOROTATE=true`) | tested |
| Status poll every 2 s and heartbeat every 10 s; reconnect after the scanner was switched off | tested |
| Scan preview in the web UI | tested |
| Own user "AirScap" on a scanner that has users (claim) | implemented, tested against a simulated scanner only |
| Gray at 150 dpi | tested |
| Gray at 300 and 600 dpi | implemented (scanned in colour, converted by AirScap), not yet tested on the device |
| Black and white | not yet: B&W gives a gray page on the iX1500 |
| Auto colour (colour or gray per page) | not yet: Auto always scans in colour on the iX1500 |
| 600 dpi colour | tested |
| Scanning via AirScan/eSCL (Image Capture, Windows Scan, SANE) | not yet: use the touch panel or the web UI |

**Recommended settings** (the setup tested above, as a Docker/Portainer stack):

```yaml
    environment:
      AIRSCAP_SCANNER_IP: 192.168.1.50      # fixed IP of the scanner
      AIRSCAP_LISTEN_PORT: 8080             # web UI: http://<host>:8080/ui/
      AIRSCAP_DATA_DIR: /data
      AIRSCAP_LOG_LEVEL: info               # debug while testing
      AIRSCAP_IX1500_AUTOROTATE: "true"
      TZ: Europe/Amsterdam
    volumes:
      - /path/on/host/airscap:/data         # settings, identity, unsent scans
```

Crop, deskew, poll and heartbeat keep their defaults. Choose the destination (Paperless-ngx, FTP or folder), colour, resolution and duplex in the web UI; those settings are kept in `/data`. The resolution set there applies to every touch-panel scan, whichever profile is tapped.

Notes:
- While a program has a session with the scanner, it ignores discovery, and it stays silent for up to 90 seconds afterwards. Only one program (AirScap or ScanSnap Home) can use the scanner at a time.
- After a rejected connection AirScap does not retry automatically, because repeated attempts can keep the scanner busy until it is switched off. Restart AirScap to try again.
- Pages arrive upright with the usual way of loading; `AIRSCAP_IX1500_ROTATE=180` turns them around if needed.
- Resolutions: 150, 300 and 600 dpi (600 dpi colour follows a ScanSnack capture; gray at 300 and 600 dpi is scanned in colour and converted). Colour mode Auto always gives colour (the iX500 decides per page itself; for the iX1500 that is not built yet), at 300 dpi when the resolution is Auto too. B&W is treated as gray: a real black-and-white page (1 bit) is not made yet. For Paperless-ngx gray is usually the better choice anyway: stamps, signatures and highlighting stay visible, and OCR makes its own black-and-white version. 600 dpi colour needs a few hundred MB of memory per page while straightening.
- With duplex, blank pages (front or back) are dropped when blank page removal is on (the default).

The command sequences follow [ScanSnack](https://github.com/elte0/scansnack) (MIT), which documented and tested them on a real iX1500; AirScap's Go code is an independent implementation. Some findings (unicast-only discovery, the meaning of RESERVE -4, blank reverse sides) come from the protocol notes of [panelbeater](https://github.com/appositeit/panelbeater); no code was taken from it. Research notes (Dutch): [docs/ix1500-onderzoek.md](docs/ix1500-onderzoek.md).

## Web UI

Access the built-in management interface at `http://<host>:8080/ui/`. It asks for a login: user `admin` and the password from `AIRSCAP_UI_PASSWORD`, or, if that is not set, a password that AirScap generates on first start and keeps in `<data dir>/ui-password` (the log names the file). Scripts can use `AIRSCAP_UI_TOKEN` as a bearer token.

The UI only answers under an IP address, `localhost`, a `.local` name or a name listed in `AIRSCAP_ALLOWED_HOSTS` (protection against DNS rebinding), and changes must come from the UI's own page (protection against cross-site requests). The eSCL/AirScan endpoint has no login, because AirScan clients cannot log in; keep AirScap on a trusted network.

- **Status** &mdash; Connection state, ADF paper presence, error states (paper jam, cover open, multi-feed)
- **Device Info** &mdash; Scanner name, serial, IP, firmware revision
- **Button Scan Settings** &mdash; Color mode, resolution, paper size, output format, JPEG quality, duplex, blank page removal, bleed-through reduction
- **Save Destination** &mdash; Configure local folder / FTP / Paperless-ngx for button scans
- **AirScan Settings** &mdash; Auto paper size detect, bleed-through reduction, B&W density overrides for AirScan clients
- **OCR Settings** &mdash; Toggle OCR on/off for eSCL and button scans independently (shown when OCR engine is available)
- **eSCL Endpoint** &mdash; URL for manual eSCL client configuration
- **i18n** &mdash; English / Dutch toggle

## Configuration

Scanner discovery and startup settings are configured via environment variables.

| Variable | Default | Description | Notes |
|---|---|---|---|
| `AIRSCAP_PASSWORD` | auto-derive | Scanner pairing password | \* |
| `AIRSCAP_PASSWORD_FILE` | &mdash; | Path to password file | \* |
| `AIRSCAP_SCANNER_IP` | auto-discover | Scanner IP address. Strongly recommended: only this address is then accepted for discovery replies and scan-button events | |
| `AIRSCAP_LISTEN_PORT` | `8080` | HTTP listen port | |
| `AIRSCAP_LISTEN_ADDR` | all addresses | Bind to one address, e.g. `192.168.1.10` or `192.168.1.10:8080` | |
| `AIRSCAP_UI_USER` | `admin` | Web UI user name | |
| `AIRSCAP_UI_PASSWORD` / `_FILE` | generated | Web UI password (generated into `<data dir>/ui-password` if unset) | |
| `AIRSCAP_UI_TOKEN` / `_FILE` | &mdash; | Bearer token for the web UI API | |
| `AIRSCAP_UI_AUTH` | &mdash; | `none` turns the login off (only behind a proxy that logs in) | |
| `AIRSCAP_ALLOWED_HOSTS` | &mdash; | Extra host names for the web UI, comma-separated | |
| `AIRSCAP_SAVE_ROOTS` | `/scans`, data dir | Folders that button scans may be saved in, comma-separated | |
| `AIRSCAP_DEVICE_NAME` | from scanner | mDNS display name | |
| `AIRSCAP_LOG_LEVEL` | `info` | Log level (`debug` / `info` / `warn` / `error`) | |
| `AIRSCAP_DISCOVERY_INTERVAL` | `5s` | Time between discovery packets while AirScap looks for the scanner, at start-up and when reconnecting (it keeps waiting instead of exiting) | \*\*\*\* |
| `AIRSCAP_DATA_DIR` | no persistence | Directory for persistent settings | \*\* |
| `AIRSCAP_OCR_MODEL_DIR` | &mdash; | Path to OCR model directory | \*\*\* |
| `AIRSCAP_OCR_DEVICE` | `cpu` | OCR inference device (`cpu` / `cuda`) | |
| `AIRSCAP_IX1500_CLAIM` | `false` | iX1500: add AirScap as a user on the scanner (writes to the scanner) | |
| `AIRSCAP_IX1500_NAME` | `AirScap` | iX1500: user name shown on the touch panel (max. 30 characters) | |
| `AIRSCAP_HOST_ID` / `AIRSCAP_USER_ID` | &mdash; | iX1500: use an existing scanner user instead (e.g. ScanSnap Home's) | |
| `AIRSCAP_IX1500_CROP` | `true` | iX1500: crop pages to the paper | |
| `AIRSCAP_IX1500_DESKEW` | `true` | iX1500: straighten pages that went in crooked | |
| `AIRSCAP_IX1500_RAW_DIR` | &mdash; | iX1500: keep every page as the scanner sent it in this folder (for diagnosing cropping and turning; scans can be private) | |
| `AIRSCAP_IX1500_AUTOROTATE` | `false` | iX1500: turn pages whose text is upside down (180° only; a side without enough text follows the other side of the sheet) | `true` in docker-compose.yml |
| `AIRSCAP_IX1500_POLL` | `2s` | iX1500: how often to ask the scanner's status while connected (ScanSnap Home: `250ms`) | |
| `AIRSCAP_IX1500_HEARTBEAT` | `10s` | iX1500: how often to send the UDP heartbeat while connected (ScanSnap Home: `500ms`; max. `25s`) | |
| `AIRSCAP_IX1500_ROTATE` | `0` | iX1500: `180` turns pages around | |

\* If you have changed the default password, specify the password you set. Use one or the other.
\*\* When running under systemd, settings are persisted to `STATE_DIRECTORY` even if unset.
\*\*\* When set, the OCR engine is enabled and can add transparent text layers to PDF output. Requires ONNX Runtime and ndlocr-lite model files.
\*\*\*\* With `AIRSCAP_SCANNER_IP` set and no `AIRSCAP_PASSWORD`, AirScap saves the scanner's serial number in `<data dir>/scanner.json` (owner-only) after the first discovery. Later starts use it and do not wait for the scanner: the web UI comes up at once and AirScap connects when the scanner is switched on. If another scanner answers at that IP, AirScap saves the new serial and starts again. Delete the file to force a new discovery.

See [`dist/env.example`](dist/env.example) for a full template.

## Verify

```bash
# Check mDNS advertisement (macOS)
dns-sd -B _uscan._tcp

# Check eSCL capabilities
curl -s http://localhost:8080/eSCL/ScannerCapabilities | head -20

# Scan via SANE
scanimage -L
scanimage --device 'airscan:e0:ScanSnap iX500' --format=jpeg -o scan.jpg
```

## OCR Tool

AirScap includes a built-in Japanese OCR engine, a Go reimplementation of [NDLOCR-Lite](https://github.com/ndl-lab/ndlocr-lite), using ONNX Runtime for layout detection (DEIM) and character recognition (PARSeq).

### Integrated OCR

Set `AIRSCAP_OCR_MODEL_DIR` to enable the OCR engine. You can toggle OCR on/off for eSCL scans and button scans independently from the Web UI. When enabled, PDF output automatically includes a transparent text layer for searchable PDFs.

```bash
# Start with OCR enabled
AIRSCAP_OCR_MODEL_DIR=./ndlocr-lite/src ./airscap
```

If OCR processing fails for a page, it falls back to a plain image PDF with a warning log.

### Standalone `ndlocr-pdf` Command

The bundled `ndlocr-pdf` command applies Japanese OCR to scanned images and generates searchable PDFs with selectable text.

### Prerequisites

- [ONNX Runtime](https://onnxruntime.ai/) shared library (`libonnxruntime.dylib` / `libonnxruntime.so`)
- ndlocr-lite model files (included as a submodule)

```bash
# macOS
brew install onnxruntime

# Linux (Ubuntu/Debian)
apt install libonnx-dev

# Fetch submodule
git submodule update --init
```

### Build & Usage

```bash
# Build
go build -o ndlocr-pdf ./cmd/ndlocr-pdf/

# Single image → searchable PDF
./ndlocr-pdf --sourceimg scan.jpg --output output.pdf

# All images in a directory → single PDF
./ndlocr-pdf --sourcedir ./scanned/ --output book.pdf

# Also output JSON/TXT
./ndlocr-pdf --sourcedir ./scanned/ --output book.pdf --json --txt
```

| Flag | Default | Description |
|------|---------|-------------|
| `--sourceimg` | | Input image file |
| `--sourcedir` | | Input image directory |
| `--output` | (required) | Output PDF path |
| `--device` | `cpu` | Inference device (`cpu` / `cuda`) |
| `--modeldir` | `ndlocr-lite/src` | Model directory |
| `--json` | `false` | Output JSON per image |
| `--txt` | `false` | Output text per image |

Supported image formats: JPEG, PNG, BMP, TIFF, JPEG 2000

### Library Usage

The `ndlocr` package can also be used as a Go library.

```go
import "github.com/mzyy94/airscap/ndlocr"

engine, err := ndlocr.NewEngine(ndlocr.Config{
    ModelDir:    "ndlocr-lite/src",
    RuntimePath: "/opt/homebrew/lib/libonnxruntime.dylib",
    Device:      "cpu",
})
defer engine.Close()

blocks, err := engine.Recognize(ctx, img)
for _, b := range blocks {
    fmt.Printf("%s (%.2f)\n", b.Text, b.Confidence)
}
```

## Protocol

AirScap implements the **VENS** protocol &mdash; a proprietary binary protocol used by Fujitsu/Ricoh ScanSnap scanners over Wi-Fi. The implementation is based on analysis of packet captures from the official application.

Full protocol documentation:
- [protocol.en.md](protocol.en.md) (English) &mdash; VENS, iX500
- [docs/ix1500-onderzoek.md](docs/ix1500-onderzoek.md) (Dutch) &mdash; ssNR, iX1500; see also ScanSnack's [protocol-ix1500.md](https://github.com/elte0/scansnack/blob/main/docs/protocol-ix1500.md)

## License

[MIT](LICENSE)

### Third-party Licenses

This software uses the following open-source libraries:

| Library | License |
|---|---|
| [go-mfp](https://github.com/OpenPrinting/go-mfp) | BSD 2-Clause |
| [go-pdf/fpdf](https://codeberg.org/go-pdf/fpdf) | MIT |
| [zeroconf](https://github.com/grandcat/zeroconf) | MIT |
| [jlaffaye/ftp](https://github.com/jlaffaye/ftp) | ISC |
| [golang.org/x/image](https://pkg.go.dev/golang.org/x/image) | BSD 3-Clause |
| [onnxruntime-purego](https://github.com/shota3506/onnxruntime-purego) | Apache 2.0 |

The iX1500 support builds on the protocol work of [ScanSnack](https://github.com/elte0/scansnack) (MIT); its profile template (`internal/ssnr/profile_template.json`) and test vectors from its anonymised captures are used under that license.
| [yaml.v3](https://github.com/go-yaml/yaml) | MIT / Apache 2.0 |
| [Noto Sans JP](https://fonts.google.com/noto/specimen/Noto+Sans+JP) (metrics-only embed) | OFL 1.1 |
| [Alpine.js](https://alpinejs.dev/) | MIT |
| [Bulma](https://bulma.io/) | MIT |
| [Feather Icons](https://feathericons.com/) | MIT |

