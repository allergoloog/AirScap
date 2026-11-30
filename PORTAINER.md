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

**ScanSnap iX1500:** AirScap is alleen getest met de iX500. De iX1500 kan met de oudere ScanSnap Manager werken, dus de kans is redelijk dat dit ook gaat, maar het is niet getest. De profielen op het aanraakscherm kunnen verdwijnen zolang AirScap verbonden is. Zodra je de scanner weer met ScanSnap Home verbindt, komen ze terug.

## 6. Goed om te weten

- **Mislukte upload:** lukt het uploaden naar Paperless-ngx of FTP niet (Paperless uit, verkeerd token), dan bewaart AirScap de scan in het volume `airscap-data` onder `unsent/`. De foutmelding in de web-UI noemt die map. Je hoeft dan niet opnieuw te scannen.
- **Bestemming Map:** bestanden worden eerst onder een verborgen tijdelijke naam geschreven en pas daarna hernoemd. Paperless pakt dus nooit een half geschreven PDF op.
- **Wachtwoord en token** worden opgeslagen in `settings.json` in het volume (alleen leesbaar voor de container) en nooit naar de browser gestuurd. Laat het veld leeg om de opgeslagen waarde te houden.
- **Alleen in je thuisnetwerk.** De web-UI heeft geen inlog. Zet hem dus niet in je reverse proxy (Nginx Proxy Manager, Cloudflare Tunnel) en maak geen port forward. Dan is hij alleen vanuit je eigen netwerk bereikbaar.

## 7. Bijwerken

Na een nieuwe build: open de stack in Portainer en kies **Pull and redeploy** (repository) of **Update the stack** met **Re-pull image** aangevinkt.
