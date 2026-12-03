# AirScap (fork van allergoloog)

AirScap is een bridge in Go voor ScanSnap-scanners via wifi. Het spreekt het eigen VENS-protocol van Fujitsu/Ricoh met de scanner en biedt de scanner aan als AirScan/eSCL-scanner. Daarnaast verstuurt het knopscans naar een map, FTP of Paperless-ngx. Deze fork voegt toe: een Docker-image/Portainer-stack, een web-UI in iOS-stijl (NL/EN), en werk aan ondersteuning voor de **ScanSnap iX1500**.

## Huidige opdracht: iX1500

Lees eerst `docs/ix1500-onderzoek.md`, vooral **§9 (overdracht)**, **§10 (ScanSnack)** en **§11 (plan)**. Kort:

- Zoeken en het welkomstpakket werken. Het koppelen (`RESERVE`, 0x11) nog niet.
- Met interface-versie `0x0100` en het host-ID van de ScanSnap Home-gebruiker in `RESERVE` geeft de iX1500 nu status **-7** (eerst -5). Het token (willekeurig of MAC) maakt geen verschil.
- **-7 betekent: het host-ID is niet de gebruiker die op het aanraakscherm geselecteerd is.** Dat staat in ScanSnack (`github.com/elte0/scansnack`, MIT), een Python-project dat de iX1500 via wifi al werkend heeft. Lees **§10** voor wat daaruit voor AirScap volgt, inclusief de volgende proef (C1).
- **Aanpak:** de werkende iX1500-volgorde van ScanSnack (MIT) naar Go overzetten in een nieuw pakket `internal/ssnr/`, stap voor stap volgens §11.4. Eerst met de identiteit van de VM (geen schrijfactie), pas later en alleen met toestemming een eigen gebruiker "AirScap" op de scanner.
- **Stand:** de overzetting staat op branch `ix1500-ssnr` (pakket `internal/ssnr/`, zie §11.5), PR #8. Testimage: `ghcr.io/allergoloog/airscap:ix1500-ssnr`. PR #7 (de `RESERVE`-experimenten) is daardoor vervangen.
- **Werkt (§11.9–11.10):** de gebruikerslijst van deze scanner is leeg (ScanSnap Home voor Windows, enkele-gebruikersstand). AirScap verbindt dan met een eigen identiteit en neemt het gebruikers-ID van de profielen over; de knop op het aanraakscherm scant naar Paperless, dubbelzijdig, lege achterkanten weg, bijgesneden en rechtgezet. Niets geschreven. De claim (`AIRSCAP_IX1500_CLAIM`) is alleen nodig bij scanners met gebruikers en is nog niet op een echte scanner getest.

De gebruiker heeft een iX1500 in het eigen netwerk. AirScap draait als Portainer-stack op een NAS (host-netwerk). ScanSnap Home draait in een Windows-VM op dezelfde NAS. IP-adressen en poorten staan in `CLAUDE.local.md` (niet in git). Behalve bij opnames moet ScanSnap Home uit staan: de scanner praat met één programma tegelijk.

**Let op:** de iX1500 stopt met antwoorden op zoekverzoeken na een reeks mislukte `RESERVE`-pogingen, en herstelt pas na uit- en aanzetten. Doe per proef één poging, en laat de gebruiker de scanner vooraf uit en aan zetten. De testversie probeert bij een ssNR-scanner na een mislukte `RESERVE` niet meer automatisch opnieuw; houd dat zo.

## Opbouw

- `cmd/airscap/`: main, omgevingsvariabelen (`AIRSCAP_*`), knopafhandeling
- `internal/vens/`: het scannerprotocol (UDP-zoeken, besturings- en datakanaal, SCSI-opdrachten). Hier zit het iX1500-werk.
  - `const.go`: magics (`VENS`, `ssNR`), `ProtocolMagic()` (wordt `ssNR` na een ssNR-welkomstpakket), poorten, opdrachtcodes
  - `packets.go`: opbouwen en ontleden van pakketten
  - `discovery.go`, `session.go`, `data.go`: netwerkverkeer
- `internal/ssnr/`: het iX1500-protocol (ssNR), los van `vens`; `internal/scanner/ix1500.go` koppelt het aan de `Scanner`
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
AIRSCAP_SCANNER_IP=<scanner-ip> AIRSCAP_LOG_LEVEL=debug AIRSCAP_LISTEN_PORT=<andere-poort> AIRSCAP_DATA_DIR=/tmp/airscap go run ./cmd/airscap
```
Gebruik een andere poort dan de productiecontainer, en stop die container tijdens experimenten, anders vechten twee instanties om de scanner en om UDP 55265.

## Werkafspraken

- **De iX500 mag niet breken.** Het bestaande pad blijft de standaard (`VENS`). Nieuw iX1500-gedrag gaat alleen aan als de scanner zich met `ssNR` meldt (`DeviceInfo.Format`).
- **Geen echte gegevens in de repo.** IP-adressen uit het eigen netwerk, poorten en mappen van de eigen opstelling, namen van afzenders op gescande documenten, serienummers, gebruikers-ID's (`user_id`, `current_user_id`), `prof_id`'s, MAC-adressen en computernamen anonimiseren in testdata, documentatie en commits. Opnames (`.pcap`, tcpdump-uitvoer) niet committen.
- **Testdata uit opnames** gaan als hex-fixture in een `_test.go`-bestand, zoals `internal/vens/discovery_ix1500_test.go`.
- **Leg bevindingen vast** in `docs/ix1500-onderzoek.md`: wat je hebt gezien, wat je hebt geprobeerd, wat het antwoord was. Onzekerheid markeren.
- **Geen code uit ScanSnap Home of de Android-app overnemen.** Alleen protocolkennis, in eigen woorden en code.
- **Kleine stappen tegen de echte scanner.** Eén nieuw soort bericht per proef. Bij onverwachte antwoorden eerst loggen (hex) en stoppen, niet blind herhalen. Stuur geen schrijfopdrachten (profielen wegschrijven, `SET_DEV_INFO`, `UPDATE_PSW`, firmware) zonder dat de gebruiker daar expliciet mee instemt.
- **Fysieke acties** (profiel aantikken, papier inleggen, ScanSnap Home starten of stoppen) vraag je aan de gebruiker. Zeg precies wat hij moet doen en wanneer.
- **Git:** werk op een branch, open een PR naar `master` van deze fork, laat de CI groen worden. Niet rechtstreeks op `master` pushen. De gebruiker communiceert in het Nederlands.
- **Web-UI:** nieuwe teksten in `messages.js` met `nl` en `en`. Houd de stijl aan (systeemlettertype, gegroepeerde lijsten, licht/donker via CSS-variabelen).
