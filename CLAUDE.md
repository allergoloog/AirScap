# AirScap (fork van allergoloog)

AirScap is een bridge in Go voor ScanSnap-scanners via wifi. Het spreekt het eigen VENS-protocol van Fujitsu/Ricoh met de scanner en biedt de scanner aan als AirScan/eSCL-scanner. Daarnaast verstuurt het knopscans naar een map, FTP of Paperless-ngx. Deze fork voegt toe: een Docker-image/Portainer-stack, een web-UI in iOS-stijl (NL/EN), en werk aan ondersteuning voor de **ScanSnap iX1500**.

## Huidige opdracht: iX1500

Lees eerst `docs/ix1500-onderzoek.md`. Kort: zoeken en het welkomstpakket werken, maar de iX1500 weigert het koppelen op de manier van de iX500 (`RESERVE` 0x11, status -5). ScanSnap Home registreert eerst een host-ID (8 bytes) en naam op de scanner (`0x41`/`0x100c`) en stuurt `RESERVE` met interface-versie `0x0100` en dat host-ID. AirScap stuurt `0x0004` en nullen. Uitleg in §8 van dat document. Het actuele plan staat in §8.6.

De gebruiker heeft een iX1500 op `192.168.2.153`. AirScap draait op de NAS `192.168.2.100`. ScanSnap Home draait in een Windows-VM op `192.168.2.181`. Behalve bij opnames moet ScanSnap Home uit staan: de scanner praat met één programma tegelijk.

## Opbouw

- `cmd/airscap/`: main, omgevingsvariabelen (`AIRSCAP_*`), knopafhandeling
- `internal/vens/`: het scannerprotocol (UDP-zoeken, besturings- en datakanaal, SCSI-opdrachten). Hier zit het iX1500-werk.
  - `const.go`: magics (`VENS`, `ssNR`), `ProtocolMagic()` (wordt `ssNR` na een ssNR-welkomstpakket), poorten, opdrachtcodes
  - `packets.go`: opbouwen en ontleden van pakketten
  - `discovery.go`, `session.go`, `data.go`: netwerkverkeer
- `internal/scanner/`: scantaken, PDF, opslaan (atomisch), FTP, Paperless (met bewaren in `unsent/` bij mislukken)
- `internal/webui/`: HTTP-API en `static/` (één `index.html` met Alpine.js, teksten in `messages.js` met `nl` en `en`)
- `internal/config/`: instellingen; geheimen (FTP-wachtwoord, Paperless-token) gaan nooit naar de browser
- `protocol.en.md`: protocolbeschrijving van de iX500 (van upstream)

## Bouwen en testen

Go 1.26 (zie `go.mod`). De build gebruikt een overlay die een vendor-map nodig heeft:
```
go mod vendor
go build -mod=vendor -overlay=build/overlay.json ./...
go test ./...
gofmt -l .        # moet leeg zijn
```
Docker: `docker build -t airscap .` De CI (`.github/workflows/`) draait de tests en bouwt een multi-arch image naar `ghcr.io/allergoloog/airscap`.

Draaien tegen de echte scanner, op een machine in hetzelfde netwerk:
```
AIRSCAP_SCANNER_IP=192.168.2.153 AIRSCAP_LOG_LEVEL=debug AIRSCAP_LISTEN_PORT=8092 AIRSCAP_DATA_DIR=/tmp/airscap go run ./cmd/airscap
```
Gebruik een andere poort dan de productiecontainer (8091), en stop die container tijdens experimenten, anders vechten twee instanties om de scanner en om UDP 55265.

## Werkafspraken

- **De iX500 mag niet breken.** Het bestaande pad blijft de standaard (`VENS`). Nieuw iX1500-gedrag gaat alleen aan als de scanner zich met `ssNR` meldt (`DeviceInfo.Format`).
- **Geen echte gegevens in de repo.** Serienummers, gebruikers-ID's (`user_id`, `current_user_id`), `prof_id`'s, MAC-adressen en computernamen anonimiseren in testdata, documentatie en commits. Opnames (`.pcap`, tcpdump-uitvoer) niet committen.
- **Testdata uit opnames** gaan als hex-fixture in een `_test.go`-bestand, zoals `internal/vens/discovery_ix1500_test.go`.
- **Leg bevindingen vast** in `docs/ix1500-onderzoek.md`: wat je hebt gezien, wat je hebt geprobeerd, wat het antwoord was. Onzekerheid markeren.
- **Geen code uit ScanSnap Home of de Android-app overnemen.** Alleen protocolkennis, in eigen woorden en code.
- **Kleine stappen tegen de echte scanner.** Eén nieuw soort bericht per proef. Bij onverwachte antwoorden eerst loggen (hex) en stoppen, niet blind herhalen. Stuur geen schrijfopdrachten (profielen wegschrijven, `SET_DEV_INFO`, `UPDATE_PSW`, firmware) zonder dat de gebruiker daar expliciet mee instemt.
- **Fysieke acties** (profiel aantikken, papier inleggen, ScanSnap Home starten of stoppen) vraag je aan de gebruiker. Zeg precies wat hij moet doen en wanneer.
- **Git:** werk op een branch, open een PR naar `master` van deze fork, laat de CI groen worden. Niet rechtstreeks op `master` pushen. De gebruiker communiceert in het Nederlands.
- **Web-UI:** nieuwe teksten in `messages.js` met `nl` en `en`. Houd de stijl aan (systeemlettertype, gegroepeerde lijsten, licht/donker via CSS-variabelen).
