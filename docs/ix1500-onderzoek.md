# ScanSnap iX1500 via wifi: onderzoek

Stand van zaken van 30 november 2026. Dit document is het startpunt om AirScap met de iX1500 te laten werken. §1–7 komen uit opnames (tcpdump) van een echte iX1500 (firmware `0W00`) en van ScanSnap Home voor Windows die ermee praat. §8 komt uit het ontleden van ScanSnap Home voor Windows met Ghidra (alleen protocolkennis, geen code overgenomen). Serienummers, gebruikers-ID's, MAC-adressen en computernamen zijn geanonimiseerd.

Alle getallen zijn big-endian, tenzij er "LE" (little-endian) staat. Offsets tellen vanaf het begin van het TCP- of UDP-gegevensdeel.

## Samenvatting

| Stap | iX500 (bestaande code) | iX1500 | Status |
|---|---|---|---|
| Zoeken (UDP 52217) | antwoord met magic `VENS`, 132 bytes | antwoord met `ssNR`, 144 bytes, verder zelfde indeling | werkt (PR #4) |
| Welkom op TCP 53219/53218 | `VENS` | `ssNR` | werkt (PR #5): AirScap neemt de magic over |
| Koppelen met `RESERVE` (0x11) + wachtwoord-identity | geaccepteerd | **geweigerd**, status `0xFFFFFFFB` (-5) | geblokkeerd |
| Koppelen zoals ScanSnap Home | n.v.t. | opdracht `0x41` met JSON | nog niet gebouwd |
| Knopmelding, scannen | bekend | onbekend | nog niet onderzocht |

De iX1500 weigert `RESERVE` met -5, zowel bij de profielweergave "Alle gebruikers" als "Geselecteerde gebruiker", en ook als ScanSnap Home niet draait. ScanSnap Home gebruikt `RESERVE` helemaal niet. Om verder te komen moet AirScap de `0x41`-berichten van ScanSnap Home nadoen.

## 1. Zoeken (UDP)

AirScap stuurt het bestaande `VENS`- en `ssNR`-zoekpaar naar UDP 52217. De iX1500 antwoordt vanaf 52217 naar de clientpoort 55264 met 144 bytes:

| Offset | Grootte | Inhoud | Voorbeeld |
|---|---|---|---|
| 0 | 4 | magic | `ssNR` |
| 4 | 4 | ? | `00000000` |
| 8 | 4 | ? (iX500: protocolversie 0x0004 + subtype 0x0030) | `01000030` |
| 12 | 4 | ? (iX500: `FFFFFFFF`) | `00000000` |
| 16 | 4 | IP scanner | `c0a80132` |
| 22 | 2 | TCP-datapoort | `cfe2` (53218) |
| 26 | 2 | TCP-besturingspoort | `cfe3` (53219) |
| 28 | 6 | MAC | |
| 36 | 4 | status (1 = niet verbonden) | `00000001` |
| 40 | 64 | serienummer, NUL-opgevuld | `iX1500-A11A123456` |
| 104 | 16 | naam, met spaties opgevuld | `ScanSnap iX1500 ` |
| 120 | 4 | IP verbonden client | `00000000` |
| 124 | 8 | ? | `ffffffffffffffff` |
| 132 | 12 | kort serienummer | `A11A123456\0\0` |

Geïmplementeerd in `internal/vens/packets.go` (`ParseDeviceInfo`), getest in `discovery_ix1500_test.go`.

## 2. Welkomstpakket

Bij elke TCP-verbinding (53218 en 53219) stuurt de iX1500 eerst 16 bytes: `00000010 73734e52 00000000 00000000` (`ssNR`). AirScap herkent dit en gebruikt daarna `ssNR` in zijn eigen TCP-pakketten (`ProtocolMagic()` in `internal/vens/const.go`).

## 3. Wat AirScap nu stuurt en wat er misgaat

`RESERVE` (0x11, 384 bytes), met `ssNR`. Inhoud zoals in `protocol.en.md` §4.3: config-versie `0x00040500`, client-IP, poort 55265, identity afgeleid van het standaardwachtwoord (laatste 4 tekens van het serienummer), datum/tijd, clienttype `0xFFFF8170`.

Antwoord (20 bytes): `00000014 73734e52 fffffffb 00000000 00000000`. Status -5. De iX500 geeft bij een fout wachtwoord -3, dus -5 is iets anders. Waarschijnlijk "deze manier van koppelen wordt niet ondersteund".

## 4. Wat ScanSnap Home doet bij het opstarten

Volgorde zoals opgenomen. Client `<vm-ip>`, scanner `<scanner-ip>`. Elke opdracht opent een nieuwe TCP-verbinding en sluit die na het antwoord.

### 4a. Datapoort 53218: INQUIRY zonder sessie

Verzoek (64 bytes):
```
00000040 73734e52 00000001 00000000   lengte, ssNR, richting 1, 0
00000000 00000000 00000000 00000000   token = 0, gereserveerd
00000006 00000060 00000000 00000000   CDB-lengte 6, allocatie 0x60
12000000 6000 0000...                 CDB: INQUIRY, 96 bytes
```
Antwoord (136 bytes): standaard SCSI-INQUIRY-gegevens vanaf offset 40: type `06`, leverancier `FUJITSU `, product `ScanSnap iX1500 `, revisie `AB00`.

### 4b. Besturingspoort 53219: `GET_DEV_INFO` (0x13) zonder sessie

Verzoek (32 bytes): `00000020 73734e52 00000013 00000000` + 16 nullen (token 0).

Antwoord (112 bytes): `00000070 73734e52 00000000 ...`, serienummer vanaf offset 16 (NUL-opgevuld), op offset 80 de byte `0x08` (betekenis onbekend; misschien een vlag zoals "profielmodus" of "functieniveau").

### 4c. Besturingspoort 53219: aanmelden, opdracht `0x41`, subopdracht `0x1002`

Verzoek, in twee TCP-segmenten:

Kop (36 bytes):
```
000000ba 73734e52 00000041 00000000   totaal 186, ssNR, opdracht 0x41, 0
00000000 00000000 00000000 00000000   token 0, 0
00000096                              lengte van wat volgt: 150
```
Gegevens (150 bytes): een subkop van 16 bytes en daarna JSON (134 bytes):
```
02 10 00 00  00 00 00 00  00 00 00 00  96 00 00 00     subopdracht 0x1002 (LE), lengte 150 LE
{"version":1,"function_level":2,"current_user_id":"<32 hex>","host_address":"<IP client>","host_port":55265}
```
- `current_user_id` is een vaste ID per computer/gebruiker in ScanSnap Home (32 hex-tekens, zonder streepjes).
- Er wordt **geen wachtwoord** meegestuurd.
- `host_port` 55265 is dezelfde UDP-poort als bij de iX500 voor knopmeldingen.

Antwoord (36 bytes):
```
00000024 73734e52 00000000 00000000   lengte 36, ssNR, status 0
00000000 00000010                     ?, lengte van wat volgt: 16
02 10 00 00  00..00 (12 bytes)        subkop: echo van 0x1002
```

### 4d. Besturingspoort 53219: profielen ophalen, `0x41` / subopdracht `0x0001`

Verzoek: kop (36 bytes) zoals hierboven met lengte `0x10`, gevolgd door de subkop
`01 00 00 00  00 00 00 00  00 00 00 00  10 00 00 00`.

Antwoord: kop van 20 bytes (`00002005 73734e52 00000000 00000000 00001ff1`), dan de subkop `01 00 00 00 | 8 nullen | e1 1f 00 00` (JSON-lengte 8161 LE), dan JSON:

```json
{
  "profiles": [
    {
      "prof_id": "<32 hex>", "prof_name": "Scan to Paperless", "prof_desc": "…",
      "prof_type": 0, "prof_revision": 0, "disp_order": 1, "icon_id": 7, "color_id": 2,
      "classification_type": 1, "feed": "normal", "feed_select": ["normal","continuous","manual"],
      "host_address": "<IP van de computer die het profiel beheert>",
      "operate_limit": 0, "scan_limit": 0, "sdk_prof": 0, "use_default": true,
      "scan_info": [
        {"doc_type": "document", "color_mode": "auto", "color_mode_select": ["auto","color","gray","monochrome"],
         "paper_handling": "both", "paper_handling_select": ["both","single"],
         "resolution": "auto", "resolution_select": ["auto","normal","fine","superfine","excellent"],
         "service_name": ""}
      ],
      "user_id": "<32 hex>", "user_name": "<computernaam>"
    }
  ],
  "scloud_info": {"isCloudEnabled": false, "…": ""},
  "version": 3
}
```
De scanner bewaart profielen van meerdere computers (verschillende `user_id`/`user_name`). `doc_type` komt voor als `document`, `card`, `receipt`, `photo`, `unclassified`. Resolutienamen: `normal` = 150, `fine` = 200, `superfine` = 300, `excellent` = 600 dpi (af te leiden uit de iX500-tabel; 600 controleren).

Let op: de lengtevelden zijn niet consequent. In 4c telt de LE-lengte in de subkop de subkop zelf mee (150), in 4d niet (8161 = alleen JSON). Controleer dit bij meer opnames.

### 4e. Daarna: status opvragen op de datapoort

ScanSnap Home vraagt elke seconde de status op via 53218 (SCSI `C2`, toewijzing 48 bytes), in een nieuwe verbinding per keer. In die verzoeken:
- token (offset 16, 8 bytes) = MAC-adres van de client + `0000`
- offset 24 = IP-adres van de client (bij de iX500 gereserveerd)
- CDB `c2 00 00 00 00 00 00 30 00 00`

Antwoord: 88 bytes `ssNR`. Statusvelden zoals bij de iX500 §5.4, maar vanwege de grotere toewijzing langer.

## 5. Open vragen

1. Wat komt er op UDP 55265 binnen als je op het aanraakscherm een profiel aantikt? (formaat knopmelding iX1500)
2. Hoe verloopt een scan daarna? Waarschijnlijk dezelfde SCSI-reeks op 53218 als bij de iX500 (`D4` instellingen, `D5`, `E0` wachten, `28` pagina's, `D6` einde), maar met `ssNR`, MAC-token en client-IP in de kop.
3. Hoe zet ScanSnap Home een profiel op de scanner? (waarschijnlijk `0x41` met een andere subopdracht en JSON)
4. Betekenis van -5 bij `RESERVE` en van de byte `0x08` in het antwoord op `0x13`.
5. Accepteert de scanner een `current_user_id` die hij nog niet kent? Of moet die eerst ergens geregistreerd worden?
6. Wat betekent `function_level` (2)?

## 6. Plan

1. **Proef: aanmelden als bestaande gebruiker.** Stuur `0x13` en dan `0x41`/`0x0210` met de `current_user_id` van de bestaande ScanSnap Home-gebruiker en `host_address` = IP van AirScap. Luister op UDP 55265 en log alles. Tik op de scanner een profiel aan en kijk wat er binnenkomt. ScanSnap Home moet hierbij uit staan.
2. **Opname van een scan met ScanSnap Home**: TCP 53218/53219 én UDP 55265 tijdens het aantikken van een profiel en een scan van 2 pagina's dubbelzijdig.
3. **Opname van een profiel bewerken** in ScanSnap Home (naam wijzigen of nieuw profiel), om te zien hoe profielen worden weggeschreven.
4. Daarna in AirScap: een iX1500-pad naast het bestaande iX500-pad, gekozen op basis van de magic van het zoekantwoord (`DeviceInfo.Format == "ssNR"`).

Tweede bron: de Android-app ScanSnap Home (pakket `com.ricoh.pfu.scansnaphome`) ondersteunt de iX1500 via wifi en is met jadx te ontleden. Let op: een download via Uptodown leverde hun eigen installatie-app op (`com.uptodown`), niet ScanSnap Home. Haal de APK van een telefoon of van APKMirror. Gebruik uit de app alleen protocolkennis, geen code (de uitzondering voor interoperabiliteit in de EU-softwarerichtlijn, art. 6).

## 7. Opnemen

Op de NAS (de airscap-container draait met host-netwerk en kan het verkeer van de VM zien):
```
apk add --no-cache tcpdump
# alleen de VM <-> scanner, beide TCP-poorten en de knopmeldingen
tcpdump -ni eth0 -X -s 0 'host <scanner-ip> and host <vm-ip> and (tcp portrange 53218-53219 or udp port 55265)'
```
Gebruik `-i eth0` en niet `-i any`, anders zie je elk pakket twee keer (ook via `macvtap0` van de VM). Voor lange opnames: `-w /data/opname.pcap` en analyseer het bestand daarna.

## 8. Bevindingen uit ScanSnap Home voor Windows

Bron: de netwerklaag van ScanSnap Home voor Windows, ontleed met Ghidra (native C++) en een IL-disassembler (.NET). De relevante onderdelen zijn de bibliotheek die de pakketten bouwt (`PfuSsNetIF.dll`, klasse `PfuSsNetIF`, met namen in de exporttabel), de laag erboven (`SshCtlNet.dll`), het monitorproces (`PfuSsMon.exe`) en de configuratie (`Pfu.ScanSnap.ConfigControl.dll`). Hieronder staan feiten in eigen woorden. Waar iets een afleiding is, staat dat erbij.

### 8.1 Model bepaalt magic en "interface-versie"

ScanSnap Home kiest per model een protocolvariant:

| Variant | Modellen | Magic | Interface-versie |
|---|---|---|---|
| oud | o.a. iX500 | `VENS` | `0x0010` |
| nieuw | o.a. iX1500, iX1300, iX1600 | `ssNR` | `0x0100` |

De interface-versie komt terug in het koppelverzoek (§8.3) en bepaalt de lengte ervan: 128 bytes bij een versie onder `0x0100`, **384 bytes** bij `0x0100`. De `0x41`-opdrachten (§8.4) weigert de bibliotheek zelf als de versie niet `0x0100` is.

### 8.2 Het host-ID

ScanSnap Home heeft per computer twee ID's:

- **Gebruikers-ID** (`current_user_id` in de JSON): een willekeurige GUID als 32 hex-tekens, eenmalig aangemaakt en in het register bewaard.
- **Host-ID** ("SingleModeID", "UserID 8-byte format"): 8 bytes, eenmalig aangemaakt als FNV-1 64-bit-hash van de tekst van een nieuwe willekeurige GUID, en als 16 hex-tekens in het register bewaard. Het is in feite een **willekeurig 8-byte getal**. AirScap kan er zelf een maken en bewaren.

Het host-ID gaat mee in het koppelverzoek (§8.3) en wordt vooraf op de scanner geregistreerd, samen met de naam die op het aanraakscherm verschijnt (§8.4, `0x100c`). Meldingen van het paneel bevatten het host-ID van de gekozen gebruiker. Een computer reageert alleen op meldingen met zijn eigen host-ID (logregel "Recv unmatch SetHostId Trigger … myhostId").

### 8.3 Koppelverzoek `RESERVE` (0x11) zoals ScanSnap Home het bouwt

Offsets vanaf het begin van het pakket. Afwijkingen van wat AirScap nu stuurt (§3) zijn **vet**.

| Offset | Grootte | Inhoud | AirScap nu |
|---|---|---|---|
| 0 | 4 | lengte: 384 bij versie `0x0100` | 384 |
| 4 | 4 | magic (`ssNR`) | `ssNR` |
| 8 | 4 | opdracht `0x11` | `0x11` |
| 16 | 8 | sessietoken (ScanSnap Home: MAC van de client + `0000`) | willekeurig |
| 32 | 2 | **interface-versie, `0x0100`** | `0x0004` |
| 34 | 1 | appwaarde (bij AirScap `0x05`; waarde bij ScanSnap Home niet vastgesteld) | `0x05` |
| 36 | 4 | **reserveringsmodus** (zie onder) | 1 |
| 40 | 4 | 1 = er wordt een wachtwoord-identity meegestuurd | 1 |
| 44 | 4 | IP-adres client | ok |
| 48 | 4 | knopmeldingspoort (55265) | ok |
| 52 | 48 | identity uit het wachtwoord (zelfde berekening als iX500), alleen als offset 40 = 1 | ok |
| 100 | 4+4 | datum en tijd | ok |
| 108 | 8 | **host-ID (8 bytes)** | nullen |
| 116 | 4 | tijdzone-afwijking (versie ≥ 4) | `0xFFFF8170` |
| 120 | 1 | vlag; bij 1 volgen 256 bytes vanaf offset 128 | 0 |

Reserveringsmodus (offset 36): de laag erboven vertaalt zijn eigen modus 2/3/4/5 naar 5/2/3/4 op de draad; al het andere wordt 0. Welke waarde bij "reserveren voor een profiel" hoort, is nog niet vastgesteld. Kandidaten: 0 (normaal) en 2–5.

Antwoord: 20 bytes, status op offset 8. Een status ≠ 0 wordt als fout doorgegeven. De betekenis van -5 staat niet in de software (er is geen tabel met tekst).

**Waarschijnlijke oorzaak van -5:** AirScap stuurt versie `0x0004` en geen host-ID. Beide wijken af van wat de iX1500 van ScanSnap Home krijgt.

### 8.4 Opdracht `0x41` ("profile info"): kop en subopdrachten

Kop (36 bytes): lengte (36 + gegevens), magic, `0x00000041`, 0, sessietoken (8 bytes op offset 16), 8 nullen, lengte gegevens (offset 32). Daarna volgen de gegevens in een tweede TCP-segment. Antwoord: 20 bytes kop met status op offset 8 en lengte op offset 16, dan de gegevens.

Gegevens = subkop van 16 bytes + inhoud. Subkop: subopdracht (LE, 4 bytes), 8 nullen, lengte (LE, 4 bytes). Bij de algemene profielopdrachten telt die lengte de subkop mee.

| Subopdracht | Betekenis (afgeleid) |
|---|---|
| `0x0001` | profielen lezen (JSON, zie §4d) |
| `0x0002` | lezen, variant (onbekend) |
| `0x1001` | profielen schrijven |
| `0x1002` | hostgegevens zetten: JSON `{"version":1,"function_level":2,"current_user_id","host_address","host_port"}` (§4c) |
| `0x1003`, `0x1004`, `0x1006`, `0x1008`, `0x100d` | overige profielbewerkingen (onbekend) |
| `0x100c` | **host-ID en naam registreren** voor het aanraakscherm (zie onder) |
| `0x000c` | (met scanner-IP) onbekend |

`0x100c`, inhoud 196 bytes:

| Offset | Grootte | Inhoud |
|---|---|---|
| 0 | 4 | `0c 10 00 00` |
| 12 | 4 | `b4 00 00 00` (180, lengte zonder subkop) |
| 16 | 4 | 1 (LE) |
| 20 | 8 | host-ID |
| 28 | 1 | "lokaal profiel"-vlag |
| 29 | 1 | icoon-ID |
| 30 | 1 | icoonkleur |
| 32 | 128 | naam op het scherm (tekst, NUL-opgevuld) |
| 160 | 16 | ScanSnap Cloud-gebruikers-ID (leeg zonder Cloud) |
| 176 | 16 | onbekend |
| 192 | 1 | onbekend |

Dit is een **schrijfopdracht**: er komt een gebruiker bij op het aanraakscherm.

### 8.5 Meldingen van de scanner

**UDP 55265** (knopmeldingen, max. 68 bytes): magic op offset 4, code op offset 8, "paneel" op offset 14, volgnummer op offset 16 (dubbele meldingen worden genegeerd), "hostsoort" op offset 17.

| Code | Betekenis |
|---|---|
| 1, paneel 0x00 | scanknop ingedrukt |
| 1, paneel 0x20 | scanknop lang ingedrukt |
| 0x10 | scanner uit |
| 0x11, hostsoort 0–3 | scanner geforceerd vrijgegeven door: tool / mobiele app / pc via wifi / pc via usb |
| 0x20 | automatisch uitgeschakeld |
| 0x22 | uit wegens batterij |
| 0x12, 0x31 | onbekend |

**UDP 53220** (stand-by-meldingen, broadcast, max. 68 bytes): magic op offset 4, code op offset 8.

| Code | Betekenis |
|---|---|
| 0x21 | aankondiging van de scanner (bekend van de iX500) |
| 0x23 | **gebruiker gekozen op het scherm**: bevat het host-ID van die gebruiker (8 bytes) |
| 0x30 | **profiel gekozen op het scherm** ("Notice Profile") |

Afgeleide volgorde bij het aantikken van een profiel: de scanner stuurt 0x23/0x30 op UDP 53220. De computer met het juiste host-ID haalt op welk profiel gekozen is (via statusopvraag/`0x41`), stuurt `RESERVE` met zijn host-ID, en scant via de datapoort. In het monitorproces heet dit "Reserve From Panel", met JSON `{"version":1,"prof_id":"…"}`.

### 8.6 Bijgesteld plan

1. **Proef A, alleen lezen, zonder risico:** luister op UDP 53220 en 55265 en log alle pakketten als hex, terwijl ScanSnap Home in de VM gewoon werkt. Tik een profiel aan. Zo zien we het echte 0x23/0x30-pakket, met het host-ID van de VM-gebruiker.
2. **Proef B, alleen `RESERVE` aangepast:** versie `0x0100`, host-ID = dat van de VM-gebruiker (uit proef A, of uit het register `SingleModeID` in de VM), modus 0. ScanSnap Home moet dan uit staan. Geeft de scanner status 0, dan is het koppelprobleem opgelost.
3. **Proef C, schrijven (alleen met toestemming):** een eigen host-ID maken en met `0x100c` een gebruiker "AirScap" op het scherm zetten, plus `0x1002` met eigen IP en poort. Daarna een eigen profiel (`0x1001`).
4. Daarna de scan zelf: welke datapoortopdrachten na een geslaagde reservering, en hoe de profielinstellingen in de scaninstellingen (`D4`) terechtkomen.

### 8.7 Resultaat proef B (30 november 2026)

`RESERVE` met versie `0x0100`, modus 0 en het host-ID van de ScanSnap Home-gebruiker in de VM, verstuurd vanaf de NAS met ScanSnap Home uit. Overige velden als voorheen: willekeurig token, wachtwoord-identity, tijdzone `0xFFFF8170`.

Antwoord: `00000014 73734e52 fffffff9 01000000 00000000`, status **-7** (eerst -5). Op offset 12 staat nu `0x0100`, mogelijk de interface-versie van de scanner. De versiecontrole lijkt dus te slagen; de scanner weigert nu om een andere reden.

ScanSnap Home kent alleen deze statussen bij `RESERVE`: 0 = goed, 1 en -4 = al gereserveerd, -1 = parameterfout, -2 = wachtwoord aan/uit klopt niet, -3 = wachtwoord fout. -5 en -7 krijgen geen eigen tekst.

Kandidaten voor -7, het eerst te testen bovenaan:
1. Token: ScanSnap Home gebruikt MAC-adres + `0000`, AirScap willekeurige bytes. Proef B2 test dit (`AIRSCAP_TOKEN=mac`), en verandert verder niets.
2. Het host-ID is in de scanner gekoppeld aan het IP-adres van de VM (`host_address` uit `0x1002`); de NAS heeft een ander adres. Testen vraagt een schrijfopdracht (`0x1002` of `0x100c`) en dus toestemming.
3. Reserveringsmodus 0 past niet (2–5 proberen, één per keer).
4. Tijdzonewaarde op offset 116 (ScanSnap Home vult de werkelijke tijdzoneafwijking in; `0xFFFF8170` is die van Japan). Onwaarschijnlijk, de iX500 accepteert het.


**Aanvulling 30 november, later op de avond:**
- Na enkele minuten `RESERVE`-pogingen (elke 5 s, steeds -7) antwoordt de iX1500 niet meer op zoekverzoeken (UDP 52217). Het scherm blijft aan, met wifi verbonden. Pas na uit- en aanzetten antwoordt hij weer. AirScap probeert bij een ssNR-scanner daarom na een weigering niet meer automatisch opnieuw.
- Proef B2 (token = MAC) is nog niet echt getest: tijdens die poging hing de scanner al.
- Een `RESERVE` met `VENS`-magic en versie `0x0004` (eerste poging van een vers gestart proces) wordt door de iX1500 niet beantwoord: hij sluit de verbinding (EOF). Eerder, met `ssNR` en `0x0004`, kwam -5.
- **Proef B2** (`RESERVE` met `ssNR`, versie `0x0100`, modus 0, host-ID, token = MAC van de NAS + `0000`, één poging na uit/aan): weer status **-7**. Het token is dus niet de oorzaak.
- Volgende stap: de echte `RESERVE` van ScanSnap Home opnemen bij een scan via het aanraakscherm (alleen meekijken), en die veld voor veld vergelijken met die van AirScap.

## 9. Overdracht (30 november 2026, eind van de avond)

Voor wie hier verder gaat (Claude Code of een mens). Dit is de stand na een avond proeven tegen de echte scanner.

### 9.1 Wat werkt

- Zoeken (UDP 52217 → 55264): de iX1500 antwoordt met een `ssNR`-pakket van 144 bytes; `ParseDeviceInfo` leest het (PR #4, gemerged).
- Welkomstpakket op 53219: `ssNR`; AirScap schakelt daarna over op `ssNR` voor uitgaande pakketten (PR #5, gemerged).

### 9.2 Wat er op branch `ix1500-reserve-hostid` (PR #7) bij is gekomen

Alleen actief als de scanner `ssNR` spreekt; de iX500 (`VENS`) krijgt hetzelfde als vroeger (tests).

| Wat | Hoe |
|---|---|
| `RESERVE` met versie `0x0100`, modus 0, host-ID op offset 108 | `internal/vens/reserve_ssnr.go`, `packets.go` |
| host-ID instellen | `AIRSCAP_HOST_ID` (16 hex, vorm van `SingleModeID` uit het register) |
| modus overschrijven | `AIRSCAP_RESERVE_MODE` (standaard 0) |
| token = MAC van de NAS + `0000` | `AIRSCAP_TOKEN=mac` (`scanner.TokenFromMAC`, `vens.LocalMAC`) |
| `RESERVE` pas bouwen na het welkomstpakket | `ControlSession.sendRecvBuild`; voorheen ging de eerste poging na opstarten als `VENS`/`0x0004` de deur uit |
| na mislukte `RESERVE` bij ssNR niet meer automatisch opnieuw | `Scanner.blockRetryIfSSNR` |
| `RESERVE`-verzoek (zonder identity) en antwoord als hex in debuglog | `session.go` |
| testimage per `ix1500-*`-branch | `.github/workflows/docker.yml` |

Het host-ID van de VM-gebruiker staat in `HKCU\Software\PFU\ScanSnap Home`, waarde `SingleModeID`. De gebruiker heeft het; het hoort niet in de repo. Zonder `AIRSCAP_PASSWORD` zoekt AirScap bij het opstarten eerst het serienummer op; de gebruiker heeft het wachtwoord (laatste 4 tekens van het serienummer) daarom in de stack gezet.

### 9.3 Proeven en resultaten

| Proef | `RESERVE` | Antwoord |
|---|---|---|
| uitgangssituatie | `ssNR`, versie `0x0004`, modus 1, host-ID 0 | -5 |
| eerste poging na opstarten (oude bug) | `VENS`, versie `0x0004` | verbinding dicht (EOF) |
| B | `ssNR`, `0x0100`, modus 0, host-ID VM, willekeurig token | **-7** |
| B2 | als B, token = MAC NAS + `0000` | **-7** |

Antwoord bij -7: `00000014 73734e52 fffffff9 01000000 00000000`. Na enkele minuten pogingen elke 5 s hing de scanner (zie §8.7).

### 9.4 Volgende stap: de echte `RESERVE` van ScanSnap Home opnemen

ScanSnap Home stuurt `RESERVE` niet bij het opstarten (§4), maar pas bij een scan. Opname (alleen meekijken, niets schrijven):

1. AirScap-stack stoppen; ScanSnap Home in de VM starten.
2. Op de NAS: `sudo tcpdump -ni any -X -s 0 'host <scanner-ip> and (tcp port 53219 or udp port 55265 or udp port 53220)' | tee /tmp/ix1500-scan.txt`
3. Op het aanraakscherm een profiel aantikken, één vel scannen, Ctrl+C.

Daarin zoeken:
- het pakket met opdracht `0x11` van `.181` naar `.153`: vergelijk elk veld met dat van AirScap (§8.3). Let vooral op offset 34 (appwaarde), 36 (modus), 40 (wachtwoordvlag), 52–99 (identity), 116 (tijdzone), 120 (vlag + 256 bytes vanaf 128);
- wat ScanSnap Home vlak vóór `RESERVE` stuurt (bijvoorbeeld `0x41`-opdrachten of `GET_DEV_INFO`);
- de UDP-melding na het aantikken (0x23/0x30 op 53220, of iets op 55265): dat is proef A.

Daarna `RESERVE` van AirScap één veld per proef gelijkmaken, telkens één poging na uit/aan van de scanner.

### 9.5 Kandidaten voor -7 die nog open staan

1. Een veld dat afwijkt van ScanSnap Home: modus, wachtwoordvlag/identity (de scanner kan een wachtwoord uit hebben staan), tijdzone, of het blok vanaf offset 120.
2. Het host-ID is in de scanner gekoppeld aan het IP-adres van de VM (`host_address` uit `0x1002`). Testen vraagt een schrijfopdracht (`0x41`/`0x1002`, of `0x100c` voor een eigen gebruiker "AirScap") en dus **uitdrukkelijke toestemming van de gebruiker**.
3. Er moet vóór `RESERVE` iets anders gebeuren (een `0x41`-opdracht of een paneelmelding).

### 9.6 Extra feiten uit ScanSnap Home (aanvulling op §8.3)

- Identity: elk teken van het wachtwoord wordt 3 cijfers (max. 16 tekens, max. 48 bytes); AirScap doet dat al zo. Offset 40 = 1 alleen als er een wachtwoord is ingesteld; anders 0 en geen identity.
- Offset 34 is bij ScanSnap Home de instelling "KeepAliveInterval" uit zijn ini-bestand (niet 0). AirScap stuurt 5; de standaardwaarde van ScanSnap Home is niet vastgesteld.
- Offset 116: bij versie ≥ 4 de tijdzoneafwijking van de computer (Windows "bias", byte-omgekeerd). `0xFFFF8170` (-32400) komt van upstream en is de waarde voor Japan. Voor Nederland zou het iets anders zijn.
- Offset 0: 384 bij versie ≥ `0x0100`, anders 128.
- Het host-ID gaat als 8 bytes in de volgorde van de hex-tekst (`%02X` × 8).
- `RESERVE`-statussen die ScanSnap Home kent: 0 goed, 1 en -4 al gereserveerd, -1 parameterfout, -2 wachtwoord aan/uit klopt niet, -3 wachtwoord fout. -5 en -7 heeft hij geen tekst voor.

### 9.7 Ontleden van ScanSnap Home opnieuw doen

De ontlede bestanden staan niet in de repo (alleen protocolkennis, geen code van PFU). Nodig: de installatiemap van ScanSnap Home (de gebruiker heeft die als zip). Relevante bestanden: `PfuSsNetIF.dll` (pakketten, met namen in de exporttabel, o.a. `ReserveScanner`, `ExecProfileInfoCmd`), `SshCtlNet.dll`, `PfuSsMon.exe` (monitor, paneelmeldingen), `Pfu.ScanSnap.ConfigControl.dll` en `PfuSshProfile.dll` (.NET; host-ID). Gebruikt: Ghidra 11 headless voor de native bestanden, een IL-disassembler (bijv. Python `dnfile`) voor .NET.

## 10. Externe bron: ScanSnack (gevonden 30 november 2026)

Er is een open-sourceproject dat de iX1500 via wifi al werkend heeft: **ScanSnack** (`github.com/elte0/scansnack`, Python, MIT-licentie, versie 0.6.2 van 19 november 2026). Het bevat een AirScan-bridge, een desktopapp en een protocolbeschrijving (`docs/protocol-ix1500.md`), gebaseerd op opnames van ScanSnap Home en live-proeven. Het bevestigt veel van §8 en verklaart -7. Hieronder in eigen woorden wat voor AirScap telt; offsets zijn omgerekend naar het volledige pakket (kop van 32 bytes + inhoud).

**Status -7 (`fffffff9`) bij `RESERVE` met modus 0 betekent: dit host-ID is niet de gebruiker die op het aanraakscherm geselecteerd is.** De scanner vergelijkt het host-ID met de geselecteerde gebruiker (te zien in de C2-status, bytes 32–39). -4 (`fffffffc`) betekent: de scanner staat nog in de koppelstand. Op het moment van proef B en B2 stond er geen gebruiker geselecteerd (scherm "Start de software op het apparaat…").

`RESERVE` zoals ScanSnap Home het stuurt (volgens ScanSnack, byte voor byte gelijk aan hun opname):

| Offset | ScanSnap Home | AirScap testversie |
|---|---|---|
| 32 | `01 00` (versie) | gelijk |
| 34 | `1e` (30, keep-alive-interval) | `05` |
| 36 | 0 = verbinden, 5 = koppelen | 0 |
| 40 | 0 (geen wachtwoord, geen identity) | 1 + identity |
| 44 / 50 | IP / poort | gelijk |
| 100 | datum en tijd (lokaal) | gelijk |
| 108 | host-ID | gelijk |
| 116 | tijdzone in seconden (−UTC-afwijking) | `0xFFFF8170` (Japan) |

Volgorde bij opstarten van ScanSnap Home: datapoort 53218 openen (INQUIRY, VPD f0, `E7`, daarna C2-status elke 250 ms) → op 53219 `0x13` → `0x41` "gebruikers en profielen lezen" → `0x41` "host aanmelden" (JSON met `host_address` enz.) → `RESERVE` modus 0 → nieuwe datapoortverbinding met alleen C2-polling. Daarna een UDP-heartbeat (`ssNR`, volgnummer 1, vlag `0x1000`) en elke ~10 s opnieuw "host aanmelden".

Scannen: `0x41` "profielen lezen" → `0x41` "profiel kiezen" (`{"version":1,"prof_id":…}`) → op 53218 `D5 … D6`. Zonder "profiel kiezen" weigert de scanner `D5`.

Scanknop op het scherm: UDP-pakket van 48 bytes naar de `host_port` van de geselecteerde host (bij ons 55265), drie keer.

Zoeken: zolang een host een sessie heeft, antwoordt de scanner op geen enkel zoekverzoek, en na het sluiten blijft hij nog 15 tot 90 s stil. **Dat verklaart waarschijnlijk het "vastlopen" van §8.7**: een half opgezette sessie van AirScap, of de opeenvolgende pogingen, hielden hem bezet.

Notatie: ScanSnack schrijft de `0x41`-subopdracht als 16-bit big-endian (`0x0100`, `0x0210`, `0x0610`, `0x0110`); in §4 en §8.4 staat dezelfde bytevolgorde als 32-bit little-endian (`0x0001`, `0x1002`, …). Het zijn dezelfde bytes.

Een eigen gebruiker aanmaken ("claim") gaat bij ScanSnack zo: koppelstand (`RESERVE` modus 5) → `0x41` "gebruikers/profielen schrijven" met de volledige lijst plus een eigen gebruiker en profiel → "host aanmelden" → koppelstand afsluiten (`0x30` → `0x12` → `RESERVE` modus 0). Daarna de nieuwe gebruiker op het scherm selecteren. Dit is een **schrijfactie op de scanner**; mislukt hij halverwege, dan blijft de scanner in de koppelstand hangen tot hij uit en aan gaat.

### 10.1 Bijgestelde volgende stap

1. **Proef C1 (geen schrijfactie):** ScanSnap Home in de VM starten, op het aanraakscherm de gebruiker van de VM selecteren, ScanSnap Home volledig afsluiten, 2 minuten wachten, dan AirScap starten met het host-ID van de VM. Verwachting: status 0 in plaats van -7.
2. Daarna de velden gelijkmaken met ScanSnap Home (keep-alive `0x1e`, geen wachtwoord, echte tijdzone) en de opstartvolgorde van hierboven nabouwen.
3. Scannen via "profiel kiezen" + `D5…D6`.
4. Op termijn een eigen gebruiker "AirScap" (claim), alleen met uitdrukkelijke toestemming van de gebruiker.

ScanSnack is MIT-gelicentieerd. Overnemen van ideeën en structuur mag; bij het overnemen van code de licentie- en auteursvermelding meenemen.

## 11. Plan: de iX1500-aanpak van ScanSnack naar Go overzetten

ScanSnack scant aantoonbaar met een iX1500 (live getest, golden tests op geanonimiseerde opnames). In plaats van ScanSnap Home verder te ontleden, nemen we hun werkende volgorde over. Zowel ScanSnack als AirScap zijn MIT; ideeën, volgorde en testvectoren mogen we overnemen, met naamsvermelding (in `README.md` en bovenaan de nieuwe Go-bestanden). Hun code staat in `src/scansnap/adapters/ix1500/` (wire, control, scsi, device, scanner, button, discovery, identity).

### 11.1 Opbouw in AirScap

Nieuw pakket `internal/ssnr/` (los van `internal/vens/`, zodat de iX500 ongemoeid blijft):

| Bestand | Inhoud | Bij ScanSnack |
|---|---|---|
| `wire.go` | clientkop 32 B (lengte, `ssNR`, opdracht, 0, MAC 6 B, 0, extra 4 B, 0), serverkop 16 B, frame lezen | `wire.py` |
| `control.go` | één TCP-verbinding per opdracht: `0x13`, `0x30`, `0x12`, `0x11` (inhoud 352 B), `0x41` JSON (`0x0100` lezen, `0x0110` schrijven, `0x0210` aanmelden, `0x0610` profiel kiezen) | `control.py` |
| `scsi.go` | blijvende verbinding op 53218: SCSI-kader (CDB-lengte, in-lengte, **uit-lengte**, CDB 16 B, data), INQUIRY, VPD f0, `E7`, C2-polling elke 250 ms, REQUEST SENSE | `scsi.py` |
| `session.go` | opstartvolgorde als ScanSnap Home: kanaal A (INQUIRY, VPD f0, E7, C2) → `0x13` → `0x0100` → `0x0210` → `0x11` modus 0 → kanaal A dicht, kanaal B (alleen C2) → UDP-heartbeat (`ssNR`, seq 1, vlag `0x1000`, elke 0,5 s) → elke 10 s `0x0210` | `device.py` |
| `scan.go` | `0x0100` → `0x0610` → C2 stoppen → `D5 D8 E9 D4 03`, per vel `E0` + `28`-leesopdrachten (voor- en achterkant om en om) + beeldinfo → `D6` → C2 hervatten. Beelden zijn JPEG, 180° gedraaid, met achtergrondrand | `scanner.py` |
| `button.go` | UDP 48 B op `host_port` (55265): `ssNR`, opdracht 1, teller op offset 16; herhalingen met dezelfde teller negeren | `button.py` |
| `identity.go` | host-ID (8 B), gebruikers-ID (32 hex), MAC, naam; bewaard in `/data/ssnr-identity.json` | `identity.py` |
| `claim.go` | eigen gebruiker + profiel (schrijfactie, zie 11.3) | `control.claim` |

In `internal/scanner/` een klein interface met twee implementaties: het bestaande VENS-pad en een ssNR-pad. `Scanner` kiest op `DeviceInfo.Format`. Pagina's gaan als `vens.Page` (of een gedeeld type) naar de bestaande PDF/Paperless/FTP-afhandeling; draaien en bijsnijden gebeurt in het ssNR-pad. De knop van het aanraakscherm roept dezelfde `onButtonPress` aan als de iX500-knop.

De experimenten van PR #7 (`AIRSCAP_HOST_ID`, `AIRSCAP_TOKEN`, `AIRSCAP_RESERVE_MODE`, het ssNR-stuk in `MarshalReserveRequest`) zijn daarna overbodig. De twee algemene verbeteringen houden we: `RESERVE` pas bouwen na het welkomstpakket, en niet eindeloos opnieuw proberen.

### 11.2 Tests zonder scanner

- Byte-voor-byte tests voor de `0x11`-inhoud, `0x41`-kaders, SCSI-kaders, E9/D4-blokken en het knoppakket, met de waarden uit ScanSnack's beschrijving.
- ScanSnack heeft geanonimiseerde opnames als JSON (`tests/fixtures/captures/01_pairing.json` tot `04_…`, zonder beeldgegevens). Die kunnen als testvectoren dienen (MIT, met vermelding); anders eigen fixtures uit onze opnames, geanonimiseerd.
- Een nepscanner (TCP 53218/53219) die die opnames afspeelt, voor de volgorde van de sessie.

### 11.3 Identiteit: twee wegen

1. **Identiteit van de VM lenen (geen schrijfactie op profielen).** AirScap gebruikt het host-ID en gebruikers-ID van de ScanSnap Home-gebruiker (register, `HKCU\Software\PFU\ScanSnap Home`; naam van de waarde voor het gebruikers-ID nog na te gaan). Die gebruiker en zijn profielen staan al op de scanner. Wel stuurt AirScap bij het verbinden "host aanmelden" (`0x0210`) met het IP van de NAS, zoals ScanSnap Home dat elke 10 s doet. Geschikt als de VM toch verdwijnt. Eerste proef: C1 (§10.1).
2. **Eigen gebruiker "AirScap" (claim).** Schrijft de gebruikerslijst en een eigen profiel naar de scanner, in de koppelstand. Alleen met **uitdrukkelijke toestemming** van de gebruiker. Altijd de koppelstand afsluiten (`0x30` → `0x12` → `0x11` modus 0), ook na een fout; anders hangt het scherm op "Bezig" tot uit/aan. Gebruikersnaam max. 30 tekens; de lijst niet herschikken. Vooraf de huidige lijst (`0x0100`) bewaren als back-up.

### 11.4 Volgorde van werken

1. `wire`, `control` (alleen lezen: `0x13`, `0x0100`, `0x30`) met tests; proef: gebruikers en profielen uitlezen en loggen (geanonimiseerd).
2. `scsi` + `session` met de VM-identiteit (weg 1); proef C1: verbinden, C2-status bytes 32–39 = host-ID van de VM, `RESERVE` geeft 0.
3. `scan` + omzetten naar pagina's; proef: één vel scannen via de web-UI.
4. `button`; proef: profiel aantikken + Scan op het scherm → PDF in de Paperless-map.
5. Pas daarna, met toestemming: `claim` (weg 2) en een instelling in de web-UI om de AirScap-gebruiker aan te maken.
6. Opruimen: experimenten uit PR #7 eruit, documentatie bijwerken, README (iX1500 ondersteund, met vermelding van ScanSnack).

Per proef één poging. Na een mislukte sessie 2 minuten wachten of de scanner uit en aan zetten (zie §10 over de stilte na een sessie).

### 11.5 Stand van de uitvoering (1 december 2026)

Branch `ix1500-ssnr`. Gedaan, nog niet tegen de echte scanner getest:

- `internal/ssnr/`: kaders, besturingskanaal (`0x13`, `0x30`, `0x12`, `RESERVE`, `0x41` met gebruikers lezen, aanmelden, profiel kiezen), scankanaal met C2-polling, sessie zoals ScanSnap Home (twee scankanalen, heartbeat, aanmelden elke 10 s), scanvolgorde `D5…D6`, knoppakket, 180° draaien, identiteit (eigen bestand of bestaande gebruiker). **Geen** `0x0110` (profielen schrijven) en geen claim.
- Tests: byte-voor-byte tegen ScanSnack's opnames (`RESERVE`-inhoud, aanmelden, E9/D4, CDB's, beeldinfo) en een nepscanner over TCP die verbinden, scannen, lege lader en -7 naspeelt.
- `internal/scanner`: kiest het ssNR-pad als zoeken `ssNR` meldt; daarna verbindt het zonder opnieuw te zoeken. Scannen via de web-UI en via de knop gaat door de bestaande opslag (map, FTP, Paperless). AirScan/eSCL voor de iX1500 nog niet (geeft een duidelijke fout). Na een geweigerde `RESERVE` geen automatische nieuwe poging.
- `AIRSCAP_HOST_ID` + `AIRSCAP_USER_ID`: een bestaande scannergebruiker gebruiken (bijv. de ScanSnap Home-gebruiker: registerwaarden `SingleModeID` en `UserID`). Zonder deze twee maakt AirScap een eigen identiteit in `/data/ssnr-identity.json`; die werkt pas na claim (nog niet gebouwd).
- De `RESERVE`-experimenten van PR #7 (`AIRSCAP_TOKEN`, `AIRSCAP_RESERVE_MODE`, het ssNR-stuk in `vens.MarshalReserveRequest`) zijn verwijderd; de iX500 krijgt weer exact het oude pakket.

Nog open: het eerste beeld na 180° draaien heeft nog de achtergrondrand (bijsnijden niet gebouwd); combinaties anders dan grijs/150, kleur/300, kleur/600 zijn afgeleid; `200 dpi` wordt 300.

### 11.6 Eerste echte scan (1 december 2026)

Met de ScanSnap Home-identiteit (`AIRSCAP_HOST_ID` + `AIRSCAP_USER_ID`), ScanSnap Home uit:

- Eerste poging: E7 gaf CHECK CONDITION en de scanner sloot het scankanaal. Oorzaak: lengtebyte in de E7-CDB op de verkeerde plek (eigen typfout). Na herstel: sessie open, C2-polling en aanmelden elke 10 s stabiel.
- C2-status tijdens de sessie: bytes 32–39 (geselecteerde gebruiker) = `ffffffffffffffff`, byte 3 = `0x80` (lader leeg), byte 16 = `0xe0`. `RESERVE` werd toch geaccepteerd; `ff…ff` betekent dus mogelijk "geen keuze nodig" (één gebruiker). Onzeker.
- Scan: `0x0100` (antwoord ~7 kB JSON) → profiel "Scan to Paperless" gekozen (eigen gebruiker) → `D5 D8 E9 D4 03 E0`, dan voor- en achterkant om en om in blokken van 128 kB, beide eindigend met CHECK CONDITION + EOM → beeldinfo → `E0` geeft "geen papier" → `D6`. Eén vel kleur/300 in ~16 s. PDF naar Paperless-ngx geüpload.
- Beeldinfo bij kleur/300: breedte `0xa30`, max. hoogte `0x1130`, hoogte `0xe60`, dpi `0x12c` (300) op offset 16 en 20.

- Na 180° draaien stond de pagina **op zijn kop**: bij deze scanner en deze manier van invoeren komen de pagina's dus rechtop binnen (anders dan ScanSnack meldt; mogelijk hangt het af van hoe het papier ingelegd wordt). Draaien staat daarom standaard uit (`AIRSCAP_IX1500_ROTATE=180` zet het aan). Er zat nog een achtergrondrand om het papier; bijsnijden is toegevoegd (`AIRSCAP_IX1500_CROP`, standaard aan).

### 11.7 Eigen gebruiker "AirScap" (claim)

Op verzoek van de gebruiker gebouwd, zodat AirScap niet meer de ScanSnap Home-identiteit hoeft te lenen. Alleen actief met `AIRSCAP_IX1500_CLAIM=true` en zonder `AIRSCAP_HOST_ID`/`AIRSCAP_USER_ID`.

- AirScap maakt een eigen identiteit (`/data/ssnr-identity.json`: willekeurig host-ID, gebruikers-ID, MAC van de NAS, naam `AIRSCAP_IX1500_NAME`, standaard "AirScap").
- Vóór elke sessie leest AirScap alleen (`0x13`, `0x0100`): staat het niet in de gebruikerslijst, dan volgt de claim; staat een andere gebruiker op het scherm geselecteerd, dan stuurt het géén `RESERVE` en kijkt het 5 s later opnieuw. `ffff…`/`0000…` als selectie telt als "onbekend" (zie §11.6).
- Claim: `RESERVE` modus 5 → `0x0100` (kopie naar `/data/ix1500-users-backup-<tijd>.json`) → `0x0110` met de lijst ongewijzigd en in dezelfde volgorde plus de eigen gebruiker (icoon 9, kleur 2) en één profiel (sjabloon van ScanSnack, MIT; naam = gebruikersnaam) → aanmelden → altijd afsluiten met `0x30` → `0x12` → `RESERVE` modus 0. JSON-sleutels houden hun volgorde.
- Daarna moet de gebruiker "AirScap" op het aanraakscherm kiezen.
- Getest tegen de nepscanner (volgorde, back-up, lijst en volgorde, profiel-ID hergebruikt bij een tweede claim); nog niet tegen de echte scanner.

## 12. Externe bron: panelbeater (gevonden 1 december 2026)

[panelbeater](https://github.com/appositeit/panelbeater) is een Python-daemon (GPL-2.0-or-later) die de aanraakknop van de iX1500 onder Linux laat werken, via wifi of USB. Eigen opnames van ScanSnap Home, getest op een iX1500. Omdat de licentie GPL is, neemt AirScap (MIT) **geen code** over, alleen protocolfeiten in eigen woorden en code. De beschrijving staat in hun `docs/PROTOCOL.md`.

### 12.1 Wat overeenkomt met ScanSnack en AirScap

- Poorten, kop van 16 bytes (`ssNR`), de scanner groet eerst, één verzoek per verbinding op 53219.
- `RESERVE` (`0x11`): de waarde op body-offset 4 (bij hen "intent") is onze modus. Modus 0 alleen voor het host-ID dat de scanner als het zijne ziet (anders -7); modus 5 voor elk host-ID en nodig om de gebruikerslijst te schrijven. Modus 5 laat het scherm "Bezig…" tonen; niet herhalen.
- De lijst schrijven vervangt de hele lijst: lezen, jezelf toevoegen, alles terugsturen. `select` en profielen van anderen kan een host niet wijzigen; de gebruiker kiest op het scherm.
- `host_id` (16 hex) bedenkt de host zelf. Na een fabrieksreset en opnieuw koppelen kwam hetzelfde host-ID terug.
- Ze zien geen beveiliging: wie TCP 53219 bereikt, kan zich toevoegen.

### 12.2 Nieuw voor AirScap

- **Zoeken:** de iX1500 antwoordt op unicast, **niet op broadcast** (ook niet 255.255.255.255). Een broadcast-terugval (idee uit ferriscan) heeft dus geen zin.
- **`RESERVE` -4:** bij hen betekent -4 dat er een **USB-kabel** aan de scanner zit; zolang die erin zit weigert de scanner aanmelden via het netwerk. ScanSnack ziet -4 ook als de scanner in de koppelstand blijft hangen. De foutmelding in AirScap noemt nu beide oorzaken.
- **Knopmeldingen op UDP 55265:** alleen opdracht `0x01` is een druk op de knop. Ook `0x10` en `0x11` komen op die poort binnen; die zijn geen knopdruk (bij hen gevolgd door een mislukte scan en een herstart van de scanner). AirScap accepteert al alleen `0x01`.
- **C2-status:** byte 4 bit 0 = scanknop ingedrukt (ongeveer een halve seconde), byte 4 bit 7 = scanner slaapt. Mogelijke reserve als een UDP-melding verloren gaat. Nog niet gebruikt.
- **Afmelden:** `0x12` met de MAC en `0x01` op offset 11 van hun payload (in onze kop: het 4-bytes "extra"-veld = `00 00 00 01`). Volgens hen houdt een open registratie de scanner bezet tot een time-out. Mogelijk korter wachten na een herstart van AirScap als we bij afsluiten afmelden. Niet getest; zou een nieuw soort bericht zijn.
- **Lege achterkanten:** gemiddelde helderheid werkt niet (blanco papier telt al als een paar procent donker). Tel de pixels die echt inkt zijn, na een rand van een kwart inch weg te laten (schaduw van de invoer). Een lege kant geeft dan vrijwel 0. AirScap doet dit nu voor de achterkant bij dubbelzijdig scannen, als blanco pagina's verwijderen aan staat (`BlankPageRemoval`, standaard aan): eigen code in `internal/ssnr/blank.go`, drempel 0,02% inkt. De gemeten waarde staat in het debuglog.
- **Paneel dimt niet** zolang een host zich blijft aanmelden; de eigen slaaptimer van de scanner (mode page `0x34`) is alleen via USB in te stellen.
- **Einde van een stapel:** bij hen komt de sense "lader leeg" via het netwerk nooit; ze kijken vóór elk volgend vel naar C2 (lader leeg) op een aparte verbinding. Bij ons gaf `E0` na het laatste vel wel "geen papier" (§11.6). Bij de proef met meerdere vellen hierop letten.

### 12.3 Tegenstrijdig: lengteveld in `0x41`

Het LE-lengteveld op offset 12 van de subkop:

| bron | waarde |
|---|---|
| ScanSnack, opname van ScanSnap Home (Mac), aanmelden en `0x0110` van 8,9 kB | alleen de JSON |
| eigen opname van ScanSnap Home (Windows, §4c) | JSON + 16 (subkop meegeteld) |
| panelbeater, alle schrijfacties | JSON + 16; met alleen de JSON weigerde de scanner een lijst van 6 kB (`-2`), kleine stukken kwamen wel door |
| ScanSnack live (claim) | alleen de JSON, werkte |

AirScap stuurt nu alleen de JSON-lengte (zoals ScanSnack). Aanmelden werkt zo op deze scanner. Of de claim (`0x0110`, enkele kB) zo slaagt, blijkt bij de proef. **Weigert de scanner `0x0110` (`ffffffff` of `fffffffe`), probeer dan eerst JSON + 16** voordat je iets anders verandert.

### 11.8 Eerste claimpoging (1 december 2026)

Scanner net aangezet, ScanSnap Home uit, `AIRSCAP_IX1500_CLAIM=true`, geen computer gekozen op het aanraakscherm.

- `0x13` en `0x0100` (antwoord 7152 bytes) gingen goed; AirScap stond niet in de lijst. `RESERVE` modus 5 gaf status 0 (bytes 12–15 = `00000001`).
- De tweede `0x0100` (in de koppelstand) had **geen `conn_user.select`**. Zonder `select` kan de schrijfopdracht niet gemaakt worden (ScanSnack weigert dan ook), dus AirScap stopte vóór `0x0110`: **er is niets naar de scanner geschreven**. Daarna netjes afgesloten: `0x30` (status 3, één keer 2) → `0x12` → `RESERVE` modus 0 (status 0).
- **Fout in AirScap:** die mislukking werd niet geblokkeerd, dus AirScap herhaalde de hele claim elke 5 s (13 keer `RESERVE` modus 5 in 1,5 minuut, elke keer een back-up). Discovery bleef daarbij wel werken.
- Na elke `RESERVE` modus 5 stuurde de scanner een UDP-melding met opdracht `0x11` naar 55265 (drie keer, oplopende teller). Die ging via het VENS-pad en startte een "knopscan" (mislukte, want geen sessie). Bevestigt panelbeater: `0x11` is geen knopdruk.
- Hersteld: een mislukte claim blokkeert verdere pogingen tot een herstart. ssNR-meldingen die geen knopdruk zijn worden genegeerd.
- Tweede poging (tussenversie): AirScap wachtte zonder `select` op een keuze op het scherm, alleen lezend. `select` bleef ontbreken, ook ruim 2 minuten lang. Waarschijnlijk toont het scherm zonder verbonden programma geen computers om te kiezen, dus die keuze komt er niet zolang ScanSnap Home uit staat.
- Nu: ontbreekt `select`, dan zet AirScap in de schrijfopdracht `select` op het eigen host-ID (`kind` 1). Zo doet panelbeater het ook, met succes. Een bestaande `select` wordt nooit veranderd. Onzeker of de iX1500 van de gebruiker dit accepteert; bij weigering wordt er niets geschreven en blijft het bij één poging.
- Derde poging, terug naar de geleende ScanSnap Home-identiteit (`CLAIM=false`, `HOST_ID`/`USER_ID` gezet): de nieuwe controle vóór de sessie vond het host-ID (`SingleModeID`) **niet** in de gebruikerslijst en stopte. Vanochtend werkte deze identiteit wel (toen bestond die controle nog niet). Mogelijke verklaring: in de JSON staat het host-ID in een andere vorm (bijv. byte-omgekeerd) dan in `RESERVE`. Onzeker. Hersteld: bij een geleende identiteit alleen loggen hoe het host-ID in de lijst voorkomt (`exact`, `reversed`, `none`); `RESERVE` beslist, zoals vanochtend. Dit bepaalt ook welke vorm de claim moet schrijven.
- Vierde poging (geleende identiteit, versie met diagnose): `users=0`, `host_id_match=none`, `panel_selection=false`, 6 profielen (alle met de `user_id` van ScanSnap Home). `RESERVE` modus 0 gaf status 0 en de sessie ging open. **De gebruikerslijst van deze scanner is leeg.** ScanSnap Home voor Windows registreert zich hier kennelijk niet als gebruiker (het host-ID heet in het register ook `SingleModeID`). Bij een lege lijst accepteert de scanner `RESERVE` voor elk host-ID (dat zegt panelbeater ook) en is er geen `select`. Dat verklaart alle eerdere uitkomsten van vandaag.
- Gevolg: met een eigen identiteit is **geen claim nodig** zolang de lijst leeg is. AirScap verbindt dan direct, zonder koppelstand en zonder te schrijven. De claim blijft alleen voor scanners waar al gebruikers in de lijst staan.

### 11.9 Eigen identiteit zonder claim (1 december 2026)

- Eigen host-ID en gebruikers-ID (`/data/ssnr-identity.json`), lege gebruikerslijst: `RESERVE` modus 0 status 0, sessie open. Niets geschreven.
- **Scan via de web-UI** (kleur, 300 dpi, dubbelzijdig, 2 vellen): profiel "Scan to Paperless" gekozen (niet van ons), `D5 D8 E9 D4 03`, per vel `E0` en lezen voor- en achterkant om en om. Na het tweede vel gaf `E0` CHECK CONDITION met sense "geen papier" (`80 03`), daarna `D6`. Netjes afgesloten, ~36 s. De stelling van panelbeater dat "lader leeg" via wifi niet komt, geldt hier dus niet.
- Lege achterkanten: inktfractie achterkant vel 1 = 0,029 (bedrukt), achterkant vel 2 = 0,000002 (leeg, weggelaten). Resultaat 3 pagina's. Ruim onderscheid met de drempel 0,0002.
- **Aanraakscherm met eigen gebruikers-ID:** geen knopmelding `0x01`, wel één melding `0x10`; daarna werd de besturingspoort ~30 s onbereikbaar en verbrak de scanner de verbinding (AirScap verbond daarna opnieuw). Met het gebruikers-ID van ScanSnap Home kwam er wel `0x01`. Vermoeden: het scherm scant alleen naar een host die zich aanmeldt met het gebruikers-ID dat bij de profielen hoort. Onzeker (niet bevestigd wat er op het scherm gebeurde).
- Aanpassing: bij een lege lijst neemt AirScap tijdens het draaien het gebruikers-ID over dat de meeste profielen bezit (uit de `0x0100`-lijst, dus zonder iets uit Windows te halen). Het identiteitsbestand blijft ongewijzigd.
- Twee scans via "Scannen en bekijken" in de web-UI kwamen niet in Paperless: die knop toont alleen een voorbeeld (zo ontworpen, upstream). Naar Paperless gaat het via de knop op het aanraakscherm.
- De pagina's stonden licht scheef en de rechte uitsnede liet een strook achtergrond langs de rand. Toegevoegd: rechtzetten (`internal/ssnr/deskew.go`, eigen code). Per rij van de verkleinde afbeelding het eerste en laatste stuk papier, een rechte lijn door de linker- en rechterrand (uitschieters eruit), beide randen moeten het eens zijn (binnen 0,4°); kantelingen tussen 0,1° en 6° worden rechtgezet, daarna pas bijsnijden. `AIRSCAP_IX1500_DESKEW` (standaard aan). De gemeten hoek staat in het debuglog ("iX1500 deskew"). Alleen met gemaakte testbeelden gecontroleerd; de voorbeeldscan van de gebruiker was al bijgesneden en dus niet bruikbaar om te meten.

### 11.10 Volledig werkend (1 december 2026)

Eigen identiteit, lege gebruikerslijst, gebruikers-ID van de profielen overgenomen: knop op het aanraakscherm gaf een gewone `0x01`-melding, profiel "Scan to Paperless" (`own=true`), dubbelzijdig 300 dpi kleur, 2 vellen. Resultaat in Paperless-ngx: 3 pagina's (lege achterkant weggelaten), rechtop, bijgesneden tot precies A4 (2480 × 3500 à 3508 pixels), randen overal papier (helderheid 249–255), recht. Rechtzetten mat 0° (vel recht ingevoerd). Niets uit Windows gehaald, niets naar de scanner geschreven.
- Web-UI: in het voorbeeldvenster staat nu een knop om de gescande pagina's naar de bestemming van de scanknop te sturen (map, FTP of Paperless), met hetzelfde bestandsformaat en dezelfde OCR-instelling. AirScap bewaart alleen het laatste voorbeeld, 30 minuten, en verstuurt het maar één keer. Geldt ook voor de iX500.

### 11.11 Herstart van de container (1 december 2026)

- Na "Re-pull" antwoordde de scanner ~50 s lang op zoekverzoeken met pakketjes van 12 bytes in plaats van de gewone 144 bytes (de oude sessie liep nog). Daarna ging de nieuwe sessie open, maar ~95 s na de herstart (dus bij de time-out van de oude sessie) werd de besturingspoort even onbereikbaar, gaf `0x0610` (profiel kiezen) `fffffffe` (-2) en verbrak de scanner de verbinding. Een knopscan (grijs) in dat venster mislukte; AirScap verbond daarna vanzelf opnieuw. De mislukking had dus niets met grijs te maken.
- Aanpassing: bij afsluiten (en bij het opgeven van een verbroken sessie) stuurt AirScap `0x12` met `00 00 00 01` in het extra-veld, zoals bij het afsluiten van de koppelstand, om zich af te melden (panelbeater gebruikt dit als "unregister"). Verwachting: na een herstart geen hangende oude sessie meer. Nog niet bevestigd.
- De 12-byte-antwoorden worden nu in hex gelogd (debug), om ze later te kunnen duiden.

### 11.12 Grijs (1 december 2026)

- Knopscan met kleurmodus "grijs" in de web-UI: AirScap stuurde het grijze D4-blok (byte 13 = `00`, byte 40 = `05`, afgeleid van ScanSnacks gray/150), maar de scanner leverde bij 300 dpi gewoon kleur: in de PDF even kleurrijk als de kleurscan (zelfde maximale kleurafwijking), en de JPEG's waren ongeveer twee keer zo groot (≈ 5 MB voor 2 vellen, ~36 s per vel). ScanSnack merkt al op dat ook "grijze" JPEG's drie kanalen hebben en dat alleen gray/150 met een opname is vastgelegd. Onzeker welke bytes ScanSnap Home bij gray/300 stuurt.
- Aanpassing: bij grijs en zwart-wit op 300 dpi vraagt AirScap de scanner om kleur (het kleurblok is bij 300 dpi live bewezen, sneller en kleiner) en zet elke pagina zelf om; op 150 dpi blijft het grijze blok (door ScanSnack vastgelegd). AirScap zet elke pagina zelf om naar een JPEG met één kanaal (het luma-kanaal van de scanner-JPEG). Zwart-wit-PDF's accepteren nu ook zulke JPEG's (drempel 128); losse zwart-wit-afbeeldingen (TIFF) voor de iX1500 zijn nog niet gemaakt.
- 600 dpi: de web-UI biedt voor de iX1500 nu 150, 300 en 600 dpi (200 viel al terug op 300). Kleur/600 volgt ScanSnacks opname (D4 byte-identiek, leeslengte 0x20000); grijs op 600 gaat in kleur en wordt omgezet. Voor de iX500 verandert er niets: 600 dpi wordt daar niet aangeboden en zou anders als 300 dpi gescand worden. Nog niet op dit apparaat getest.

### 11.13 600 dpi (1 december 2026)

- Eerste scan op 600 dpi (kleur, dubbelzijdig, een folder met een donkerblauwe voorkant): de pagina's kwamen onbewerkt in Paperless. Oorzaak: de scanner zet bij 600 dpi de volle hoogte van het scanvenster in de JPEG-kop (8808 rijen = 14,7 inch), maar stopt de beelddata aan het eind van het papier (hier na 5256 rijen) met het eindmarkeerpunt. Go's decoder weigert dat ("bad RST marker"), andere tonen de rest grijs. De scanner gebruikt één herstartinterval per blokrij (DRI 653 = 5224/8), dus de echte hoogte volgt uit het aantal herstartmarkeringen. Bij 300 dpi klopte de kop wel.
- Aanpassing: `FixJPEGHeight` zet de hoogte in de kop op het werkelijke aantal rijen (alleen kleiner, nooit groter; zonder herstartmarkeringen de hoogte uit de beeldinfo).
- Bijsnijden en rechtzetten herkenden alleen papier dat lichter is dan de achtergrond. De donkere voorkant werd daardoor niet bijgesneden en van de achterkant werd een donkere rand afgesneden. Nu: papier is wat duidelijk lichter **of** donkerder is dan de achtergrond (achtergrond gemeten langs links, rechts en boven), met drempels halverwege tussen achtergrond en papier, zodat de iets donkerdere achtergrond vlak naast het vel en de randschaduw (~2 mm bij 600 dpi) buiten blijven. Van de profielen wordt het langste aaneengesloten stuk genomen (stofstrepen in de achtergrond tellen niet mee).
- De lijnfit voor het rechtzetten gaf op deze pagina's geen uitkomst omdat er na vier rondes nog steeds enkele punten afvielen; nu maximaal acht rondes en goed als er genoeg punten dicht bij de lijn liggen. Gemeten: voorkant +0,9°/+1,0° (links/rechts), achterkant −0,9°/−0,9°. Linker- en rechterrand mogen nu 0,8° verschillen (was 0,4°).
- Nagerekend op de twee echte pagina's: beide even groot (≈ 3480 × 4940), randen overal papier, recht.

### 11.14 Automatisch draaien (2 december 2026)

**Gezien:** een scan van twee kanten (folder, voorkant tekst, achterkant omslag met foto en witte tekst op blauw) kwam helemaal op zijn kop binnen. In het profiel dat AirScap naar de scanner stuurt zit geen veld voor draaien of oriëntatie; automatisch draaien in ScanSnap Home gebeurt dus waarschijnlijk op de pc (niet bevestigd).

**Aanpak (`internal/ssnr/orient.go`):** in Latijns schrift steken meer letters boven de x-hoogte uit (b, d, h, l, hoofdletters) dan onder de basislijn (g, p, y). Per tekstregel wordt de inkt boven en onder de dichte middenband opgeteld, op een kopie van 150 dpi, in verticale stroken zodat kolommen en plaatjes geen regels samenvoegen. Donkere tekst op licht en lichte tekst op donker tellen allebei. Elke regel stemt: +1 als (boven − onder)/(boven + onder) > 0,2, −1 als < −0,2. Beslist bij een netto-uitslag van minstens 6 stemmen én minstens 25 % van de gemeten regels; anders onbeslist. (De eerste versie telde alle inkt bij elkaar op, met drempel 1,5; zie §11.15 waarom dat is vervangen.) Een onbesliste kant volgt de andere kant van hetzelfde vel (een vel dat op zijn kop ingaat, heeft beide kanten op zijn kop); is geen van beide duidelijk, dan beslist `AIRSCAP_IX1500_ROTATE`.

**Gemeten op de twee pagina's** (al bijgesneden):

| Kant | Zoals gescand | Na 180° |
|---|---|---|
| Voorkant, veel tekst | 0,51 (66 regels) → op zijn kop | 1,81 → rechtop |
| Omslag, foto | 0,75 (35 regels) → onbeslist | 1,51 |

De omslag volgt de voorkant en komt dus ook rechtop. **Onzeker:** getest op één vel echt papier en synthetische pagina's. Alleen 180°, niet 90°/270°. Niet-Latijns schrift en pagina's zonder tekst blijven onbeslist. Standaard uit: `AIRSCAP_IX1500_AUTOROTATE=true`.

### 11.15 Eerste praktijkproef draaien en bijsnijden (2 december 2026)

Twee scans van de gebruiker (A4, dubbelzijdig, 600 dpi). Alleen de verwerkte PDF's waren beschikbaar, niet de ruwe pagina's.

**Draaien.** Een ingevuld formulier (balken met witte tekst, invulvakjes, een zwarte kolom met witte rondjes) lag op zijn kop. De opgetelde verhouding was 0,86: onbeslist, dus niet gedraaid. Symmetrische vormen (vakjes, rondjes) trekken het totaal naar 1. Per regel stemmen werkt wel: −53 bij 117 regels (na 180°: +53). Opnieuw gemeten met stemmen:

| Pagina | Stemmen / regels | Uitslag |
|---|---|---|
| formulier A, op zijn kop | −53 / 117 | op zijn kop ✓ |
| Folder voorkant, op zijn kop (§11.14) | −35 / 66 | op zijn kop ✓ |
| Folder omslag | −7 / 35 | onbeslist, volgt voorkant ✓ |
| formulier B, rechtop (half bijgesneden) | +6 / 17 | rechtop ✓ |

**Bijsnijden ging fout** bij beide vellen: van formulier B bleef alleen de rechterhelft over (2044 × 3104 px), de achterkant kwam breder dan A4 en te laag binnen (5076 × 3668), en de bijna lege achterkant van formulier A (doorschijnende inkt) werd als liggend stuk van 4240 × 3240 afgeleverd en niet als leeg weggelaten. Oorzaak **onbekend**: zonder de ruwe pagina's niet na te gaan. Daarom nu `AIRSCAP_IX1500_RAW_DIR` (ruwe pagina's bewaren) en een debugregel "iX1500 crop" met het gevonden kader.

**Herhaald met debuglog (vel B):** kader voorkant (2808,3412)–(4856,7128), alleen het rechteronderkwart; achterkant (4,128)–(5068,2508), alleen de bovenste derde. De linkerrand gaf bij rechtzetten −5,6° (verworpen), en maar 931 randrijen (vel A: 1753). In de afgeleverde pagina's is het papier zelf 237–244 helder: nauwelijks lichter dan de achtergrond van de scanner (~237). **Waarschijnlijke oorzaak:** gebroken wit papier geeft een vlekkerige papierkaart, en de langste aaneengesloten strook wint. Nog niet bevestigd met de ruwe pagina's.

**Vangnet:** blokjes die duidelijk donkerder zijn dan de achtergrond (≥ 70 niveaus) buiten het kader (met een marge van 2 % voor de schaduw van de rand) betekenen dat het kader print afsnijdt; dan wordt niet bijgesneden. Een synthetische pagina die dit nabootst, gaf met de oude code een kader van alleen de rechterkant; met het vangnet blijft de hele pagina staan.

**Ruwe pagina's (vel A, lege kant voor, 2 december avond).** Voorkant: papier 248–250, achtergrond 237. Over de breedte van het vel lopen grijze banden van 241–246 waar de zwarte balken van de andere kant doorschijnen. Die vallen onder de papierdrempel (245), dus de papierkaart valt in stroken uiteen; de langste strook (onderste 44 %) won. **Oorzaak bevestigd.** Het vangnet van hierboven greep in eerste instantie ook in: de donkere schaduwlijn aan de onderrand van het papier viel buiten het te korte kader.

**Aanpassing:** de langste strook is de kern; stroken van minstens 2 % die minder dan 10 % ervan af liggen, worden erbij genomen. Op de ruwe voorkant geeft dat (140,128)–(5088,7136), het hele A4-vel; de achterkant blijft (128,140)–(5072,7164). Een smalle stofstreep in de achtergrond (< 2 %) telt niet mee.

**Lege voorkant:** de lege-paginacheck gold alleen voor achterkanten. Bij een vel dat andersom ingaat, staat de lege kant voor. De check geldt nu voor beide kanten; deze voorkant meet 1,8·10⁻⁶ inkt en valt weg.

**Na de aanpassing (20:26, vel A, lege kant voor):** lege kant (136,124)–(5084,7140), heel A4, als leeg weggelaten; formulierkant heel A4, als op zijn kop herkend (−48 / 120) en gedraaid. Eén pagina in Paperless, rechtop. ✓

**vel B (20:32), ruwe pagina's.** Het papier is gebroken wit en gekreukt: 240–244 tegen een achtergrond van 237–238. De papierkaart van de tekstkant vond alleen de rechterkant; het vangnet zag 66 675 donkere blokjes buiten dat kader en sneed niet bij (pagina met grijze randen). De afbeeldingskant (zelfde vel, iets lichter papier) gaf wel een goed kader (124,128)–(5068,7144). Beide kanten waren rechtop; de tekstkant bleef onbeslist (49 / 210, onder 25 %), de afbeeldingskant +11 / 11, dus niets gedraaid. ✓

**Aanpassing:** kan een kant geen kader vinden, dan neemt die het kader van de andere kant van het vel over, links-rechts gespiegeld (hetzelfde vel, van de andere kant gezien) en 16 pixels naar binnen (de twee sensoren liggen een paar pixels uit elkaar), maar alleen als er geen print buiten valt. Op de ruwe tekstkant: (172,144)–(5084,7128), 4912 × 6984 px.

**vel B opnieuw (20:48, op zijn kop ingevoerd):** draaien goed (tekstkant −62 / 228, afbeeldingskant −9 / 11, beide gedraaid), maar nu vonden béíde kanten geen kader (vangnet), dus ook lenen kon niet: twee pagina's met grijze randen.

**Randen in plaats van helderheid (`edgebox.go`).** Op de ruwe pagina's is elke rand van het papier duidelijk, los van hoe helder het papier is: links en rechts een schaduw (tot ~25 niveaus onder de achtergrond) met daarna een scherpe stijging naar het papier; onder een zeer donkere lijn (85–120); boven een lichte band (tot 255). Profielen zijn medianen over de middelste 80 %, elke rand wordt van buiten naar binnen gezocht en de eerste stijging na de schaduw telt (zo wordt een zwarte balk op een formulier niet voor de schaduw aangezien). EdgeBox gaat nu voor; de helderheidskaart is de terugval (bijv. donker papier, waar de rand niet boven de schaduw uitkomt); daarna lenen van de andere kant.

| Ruwe pagina | Helderheid | Randen |
|---|---|---|
| vel A, lege kant | (140,128)–(5088,7136) | (140,124)–(5084,7140) |
| formulier A | (128,140)–(5072,7164) | (124,128)–(5068,7144) |
| vel B, afbeeldingskant | (4,128)–(5068,7144)* | (124,124)–(5064,7148) |
| vel B, tekstkant | niet gevonden | (144,112)–(5084,7144) |

\* zonder rechtzetten. Alle vier kanten komen nu uit op ~4944 × 7020 px (A4 op 600 dpi).

### 11.16 Uitnodiging met gestreepte rand (2 december 2026)

**Gezien.** Een uitnodiging (wit papier, gekleurde gestreepte rand vlak binnen de papierrand) kwam als één pagina in Paperless: de lege achterkant met vouw is weggelaten (§11.15-fix werkt live). Maar de pagina was 2608 × 3680 px op 300 dpi, groter dan A4: niet bijgesneden, grijze scannerachtergrond aan alle kanten.

**Oorzaak (gemeten op de uitvoer, de ruwe pagina's waren er niet).** Links en rechts is de schaduw maar ~10 niveaus donkerder dan de achtergrond (237 → 226), minder dan de 12 die `shadowEdge` eiste. De rand (~150) erachter was donker genoeg om als "schaduw" te gelden, en het eerste stijgpunt lag pas voorbij de rand, of er werd niets gevonden. De helderheidskaart faalde ook (papier 247–249 tegen 237).

**Aanpassing.** Links en rechts zoekt `EdgeBox` niet meer naar de schaduw maar naar de stijging naar het papier: de eerste kolom die duidelijk lichter is dan de achtergrond (achtergrond + max(4, (p90 − achtergrond)/2)), nadat eerst achtergrond gezien is (de buitenste kolommen zijn op sommige pagina's lichter). Komt er eerst iets veel donkerders dan een schaduw (> 60 onder de achtergrond: drukwerk), dan faalt `EdgeBox` en neemt de helderheidskaart het over. Onder en boven ongewijzigd.

Nieuw in `cropSheet`: is het kader van de ene kant duidelijk kleiner (> 3 % in breedte of hoogte) dan dat van de andere, dan neemt die kant het gespiegelde kader van de andere over, als het past (`boxFits`). Dat vangt een vouw die als onderlijn wordt gezien.

**Getest** op alle ruwe pagina's van vandaag: kaders binnen 4 px van de vorige versie; het vel A van 20:20 (raw2), waar `EdgeBox` eerst faalde, geeft nu A4 op beide kanten. Op de uitnodiging (300 dpi uitvoer): (84,64)–(2548,3576), 2464 × 3512 = A4. Synthetische test `TestEdgeBox/border`: faalt op de oude code, slaagt nu.

### 11.17 Minder netwerkverkeer in rust (3 december 2026)

Tot nu toe volgde AirScap de tijden van ScanSnap Home: C2-status elke 250 ms en UDP-heartbeat elke 500 ms, de hele dag zolang de scanner aanstaat. De scanner gaat ondanks de verbinding gewoon in slaapstand (gezien door de gebruiker). Op verzoek nu standaard C2 elke 2 s en heartbeat elke 10 s, instelbaar met `AIRSCAP_IX1500_POLL` en `AIRSCAP_IX1500_HEARTBEAT` (100 ms–25 s, onder de keep-alive van 30 s die AirScap bij het verbinden opgeeft). Aanmelden blijft elke 10 s.

**Nog te bevestigen op de echte scanner:** blijft de sessie staan, en komt een knopdruk op het scherm nog aan? Zo niet: de oude tijden terugzetten met `AIRSCAP_IX1500_POLL=250ms` en `AIRSCAP_IX1500_HEARTBEAT=500ms`.

### 11.18 Grijs en zwart-wit op 150 dpi (3 december 2026)

Getest via "Scannen en bekijken": grijs/150 dpi en Z/W/150 dpi, dubbelzijdig. Beide gaven een grijze pagina (JPEG, 8 bit, ruim 200 grijswaarden), goed bijgesneden tot A4 en rechtgezet; de lege achterkant is weggelaten. Klaar in ongeveer 15 s.

Z/W geeft bij de iX1500 dus grijs: `scanner/ix1500.go` behandelt `ColorBW` hetzelfde als `ColorGray`, er is geen omzetting naar 1 bit. Op verzoek van de gebruiker zo gelaten: voor Paperless-ngx is grijs meestal beter (stempels, handtekeningen en markeringen blijven zichtbaar; de OCR maakt zelf een zwart-witversie). Een echte Z/W-uitvoer is pas zinvol met 1-bit-compressie in de PDF (CCITT G4 of JBIG2); als JPEG is zwart-wit nauwelijks kleiner dan grijs.

Kleur Auto: getest met Auto/Auto (300 dpi). `ix1500.go` zet alleen bij grijs en Z/W `Color` uit; Auto geeft dus altijd kleur. Een keuze per pagina (pagina's zonder kleur naar grijs omzetten) is niet gebouwd; het scheelt alleen opslag (geschat 20–40 % per pagina, niet gemeten).
