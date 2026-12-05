# AirScap in Portainer

Deze fork bouwt automatisch een Docker-image (`ghcr.io/allergoloog/airscap`) voor amd64 en arm64. Hieronder staat hoe je die als stack in Portainer draait, met Paperless-ngx als bestemming voor de scanknop.

## 1. Eenmalig op GitHub

1. **Actions aanzetten.** GitHub zet workflows in een fork standaard uit. Ga naar het tabblad **Actions** van deze repository en klik op de groene knop om ze in te schakelen.
2. **Image laten bouwen.** Kies in Actions de workflow **Docker image** en klik op **Run workflow** (branch `master`). Na een paar minuten staat het image onder **Packages** op je profiel.
3. **Image openbaar maken.** Een nieuw package op GHCR is standaard privé. Open het package `airscap`, ga naar **Package settings** en zet **Change visibility** op **Public**. Wil je het privé houden, voeg dan in Portainer onder **Registries** een GitHub-registry toe met een personal access token met `read:packages`.

## 2. Scanner voorbereiden

- De scanner moet al op je wifi zitten (via de ScanSnap-software of de WPS-knop). AirScap doet de eerste wifi-installatie niet.
- Geef de scanner in je router of UniFi een **vast IP-adres**. Dat maakt de verbinding betrouwbaarder dan zoeken via broadcast.
- **Sluit ScanSnap Home of ScanSnap Manager** (bijvoorbeeld in je Windows-VM) zolang je AirScap gebruikt. De scanner praat met één programma tegelijk.

## 3. Stack aanmaken in Portainer

**Stacks → Add stack**, geef hem de naam `airscap` en kies een van deze twee:

**A. Vanuit de repository** (dan kan Portainer later zelf updates ophalen)
- Build method: **Repository**
- Repository URL: `https://github.com/allergoloog/AirScap`
- Repository reference: `refs/heads/master`
- Compose path: `docker-compose.yml`

**B. Web editor**: plak de inhoud van [`docker-compose.yml`](docker-compose.yml).

Vul onder **Environment variables** in:

| Variabele | Voorbeeld | Toelichting |
|---|---|---|
| `SCANNER_IP` | `192.168.1.48` | Vast IP van de scanner. Leeg laten om te zoeken. |
| `LISTEN_PORT` | `8085` | Poort van de web-UI. Kies een vrije poort; 8080 is vaak al bezet. |
| `SCANNER_PASSWORD` | | Alleen invullen als je het scannerwachtwoord ooit hebt veranderd. |
| `SCANS_DIR` | `/srv/paperless/consume` | Alleen nodig als je de bestemming **Map** gebruikt. |
| `LOG_LEVEL` | `debug` | Zet op `debug` tijdens het testen, daarna `info`. |
| `DISCOVERY_INTERVAL` | `5s` | Hoe vaak AirScap naar de scanner zoekt zolang die uit staat of nog niet gevonden is. Standaard `5s`. |
| `PUID` / `PGID` | `1026` / `100` | Gebruiker en groep waarmee AirScap draait (standaard `10001`). Vul de eigenaar van je data- en scanmap in, dan hoef je geen rechten aan te passen. Niet `0` (root). |
| `IX1500_AUTOROTATE` | `true` | iX1500: pagina's die op hun kop liggen omdraaien. `false` zet het uit. |
| `IX1500_POLL` / `IX1500_HEARTBEAT` | `2s` / `10s` | iX1500: hoe vaak AirScap de status vraagt en een heartbeat stuurt. Alleen aanpassen als de verbinding wegvalt terwijl de scanner aanstaat (terug naar ScanSnap Home: `250ms` / `500ms`). |

Wil je de instellingen in een map op de NAS in plaats van in een Docker-volume, vervang dan onder `volumes` `airscap-data:/data` door bijvoorbeeld `/pad/op/de/nas/airscap:/data`. Kopieer bij een overstap eerst `settings.json` (en bij de iX1500 de identiteit) uit het oude volume, anders stel je alles opnieuw in.

Klik **Deploy the stack**.

## 4. Instellen in de web-UI

Open `http://<je-nas>:<LISTEN_PORT>/ui/`.

- Bovenaan zie je of de scanner **verbonden** is en of er papier ligt.
- Kies onder **Bestemming** voor **Paperless** en vul het adres van Paperless-ngx in (bijvoorbeeld `http://192.168.1.10:8000`) en een API-token (in Paperless onder je profiel).
- Klik op **Verbinding testen**. Je ziet meteen of het adres klopt en of Paperless het token accepteert, zonder dat je hoeft te scannen.
- Kies de instellingen voor de scanknop: kleur, resolutie, dubbelzijdig, lege pagina's overslaan.
- Leg papier in en druk op de knop van de scanner. Met **Scannen en bekijken** kun je ook vanuit de browser een testscan maken.

Liever via de consume-map? Kies **Map**, vul `/scans` in en zet `SCANS_DIR` op de consume-map van Paperless.

## 5. Testen en problemen oplossen

Bekijk in Portainer de **Logs** van de container. Met `LOG_LEVEL=debug` zie je per stap wat er gebeurt:

1. de scanner wordt gevonden (discovery)
2. koppelen lukt (`RESERVE` geaccepteerd)
3. de knop wordt ontvangen
4. pagina's komen binnen (`page received`) en de scan wordt afgerond (`scan complete`)

Blijft hij bij stap 1 of 2 hangen, controleer dan het IP-adres, of de ScanSnap-software nog verbonden is, en of het wachtwoord klopt.

**ScanSnap iX1500:** getest met een iX1500 waarop ScanSnap Home voor Windows in enkele-gebruikersstand stond. Je hoeft niets in te stellen: AirScap verbindt zelf en gebruikt de profielen die al op de scanner staan. Tik op het scherm een profiel aan en scan; AirScap volgt de instellingen uit de web-UI. In de log zie je `connected to scanner … protocol=ssNR`, bij een scan `touch panel scan request received` en `scan uploaded to Paperless-ngx`. Zet de scanner uit, dan zie je elke 10 s `attempting reconnection...`; dat is normaal. Zet je hem weer aan, dan verbindt AirScap vanzelf. ScanSnap Home moet uit staan zolang AirScap draait.

## 6. Goed om te weten

- **Mislukte upload:** lukt het uploaden naar Paperless-ngx of FTP niet (Paperless uit, verkeerd token), dan bewaart AirScap de scan in het volume `airscap-data` onder `unsent/`. De foutmelding in de web-UI noemt die map. Je hoeft dan niet opnieuw te scannen.
- **Bestemming Map:** bestanden worden eerst onder een verborgen tijdelijke naam geschreven en pas daarna hernoemd. Paperless pakt dus nooit een half geschreven PDF op.
- **Wachtwoord en token** worden opgeslagen in `settings.json` in het volume (alleen leesbaar voor de container) en nooit naar de browser gestuurd. Laat het veld leeg om de opgeslagen waarde te houden.
- **Inloggen.** De web-UI vraagt om een gebruikersnaam (`admin`) en wachtwoord. Zet je zelf geen `UI_PASSWORD`, dan maakt AirScap bij de eerste start een wachtwoord aan in de datamap, in het bestand `ui-password`. De log noemt dat bestand.
- **Alleen in je thuisnetwerk.** Het AirScan-adres (`/eSCL`) heeft geen inlog, omdat scanprogramma's niet kunnen inloggen. Zet AirScap dus niet in je reverse proxy (Nginx Proxy Manager, Cloudflare Tunnel) en maak geen port forward.

## 7. Bijwerken

**Van een versie zonder inlog:** AirScap draait niet meer als root maar als gebruiker 10001. Die moet in de datamap en de scanmap kunnen schrijven. Doe dat één keer, met de stack gestopt:
- Docker-volume: `docker run --rm -v airscap_airscap-data:/data alpine chown -R 10001:10001 /data`
- Map op de NAS: `sudo chown -R 10001:10001 /pad/op/de/nas/airscap` (en idem voor de scanmap)

Of laat de mappen zoals ze zijn en zet `PUID` en `PGID` op hun eigenaar. Die zie je met `ls -ln` (de twee getallen na de rechten), bijvoorbeeld:

```
$ ls -ln /pad/op/de/nas
drwxr-xr-x 1 1026 100 ... airscap
```

Hier zijn dat `PUID=1026` en `PGID=100`. AirScap draait dan als die gebruiker en past zelf geen rechten aan; de map moet dus al schrijfbaar zijn voor die gebruiker.


Na een nieuwe build: open de stack in Portainer en kies **Pull and redeploy** (repository) of **Update the stack** met **Re-pull image** aangevinkt.
