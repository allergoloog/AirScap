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

Volgorde zoals opgenomen. Client `192.168.2.181`, scanner `192.168.2.153`. Elke opdracht opent een nieuwe TCP-verbinding en sluit die na het antwoord.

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
tcpdump -ni eth0 -X -s 0 'host 192.168.2.153 and host 192.168.2.181 and (tcp portrange 53218-53219 or udp port 55265)'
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

## 9. Overdracht (30 november 2026, eind van de avond; zie ook §10)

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
2. Op de NAS: `sudo tcpdump -ni any -X -s 0 'host 192.168.2.153 and (tcp port 53219 or udp port 55265 or udp port 53220)' | tee /tmp/ix1500-scan.txt`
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


## 10. Opname van ScanSnap Home en proeven C1/C2 (30 november 2026, laat)

Stand na de eerste opname van een geslaagde koppeling. **Dit is de actuele stand; §9 is daarmee deels achterhaald.**

### 10.1 Hoe de opname is gemaakt

In de draaiende `airscap`-container (host-netwerk), nadat AirScap na een geweigerde `RESERVE` was gestopt met proberen (dan laat hij de scanner met rust). Portainer → Containers → `airscap` → Console (`/bin/sh`, root):

```
apk add --no-cache tcpdump
tcpdump -ni eth0 -s 0 -U -w /data/ix1500-scan.pcap 'host 192.168.2.153 and (tcp portrange 53218-53219 or udp port 52217 or udp port 55264 or udp port 53220 or udp port 55265)'
# ScanSnap Home in de VM starten, op het scherm gebruiker/profiel kiezen, 1 vel scannen, Ctrl+C
tcpdump -nr /data/ix1500-scan.pcap -X 'tcp port 53219 and host 192.168.2.181'
tcpdump -nr /data/ix1500-scan.pcap -X 'udp and host 192.168.2.153'
```

De NAS-interface heet `eth0` (BusyBox: `ip -o -4 addr`). De container ziet het verkeer van de VM. Bijlagen komen in Claude Code-sessies niet altijd door; de tekst plakken werkt. Het `.pcap` staat op de NAS in het volume van `/data` (niet committen).

### 10.2 Wat ScanSnap Home doet als op het scherm een gebruiker wordt gekozen

Alle TCP-verbindingen gaan naar 53219, één opdracht per verbinding, steeds eerst het welkomstpakket (`ssNR`, 16 bytes). Token overal: MAC van de VM + `0000`.

| Tijd | Richting | Wat | Antwoord |
|---|---|---|---|
| −3 s | scanner → broadcast UDP 53220 | code `0x23` (gebruiker gekozen), 48 bytes, zie §10.4 | |
| 0 s | PC → scanner | `0x41` subopdracht `0x1002`: JSON `{"version":1,"function_level":2,"current_user_id":…,"host_address":"<IP PC>","host_port":55265}` | status 0, gegevens: subkop `0x1002` |
| | PC → scanner | `0x41` / `0x0001`: lezen | JSON `{"conn_user":{"select":{"id":<host-ID>,"kind":1},"users":[{"app_ver":1,"color_id":2,"host_id":…,"icon_id":8,"name":<computernaam>,"prof_stat":1,"scloud_user":""}]},"profiles":[],"version":3}` |
| | PC → scanner | `0x12` RELEASE, actie 1 (32 bytes) | 16 bytes, status 0 |
| +3 s | PC → scanner | **`RESERVE`, modus 5** | **status 0**, offset 12 = `0x0100` |
| | PC → scanner | `0x41` / `0x1001`: alle profielen wegschrijven (JSON, ~5,6 kB) | status 0 |
| | PC → scanner | RELEASE, actie 1 | status 0 |
| +6 s | PC → scanner | **`RESERVE`, modus 0** | **status 0** |
| | PC → scanner | `0x30` (32 bytes) | 32 bytes, status 0, offset 16 = 2 |
| +9 s | PC → scanner | `0x41` / `0x1008`: JSON `{"feed":…,"prof_id":…,"req_mode":2,"scan_info":[…],"version":1}` | status 0 |
| +12 s | scanner → PC UDP 55265 | code `0x01` (knop/start), zie §10.4 | |
| | PC → scanner | `0x41` / `0x0002`: lezen | JSON met alleen het gekozen profiel |

Daarna stuurt de PC hartslagen (UDP 52217, `ssNR`, offset 4 = 1) en scant via 53218 (niet uitgewerkt).

Subopdrachten van `0x41` staan little-endian in de subkop: op de draad `02 10 00 00` = `0x1002` (§4c noemde dat `0x0210`).

### 10.3 `RESERVE`: ScanSnap Home (geaccepteerd) en AirScap (-7)

| Off | Veld | ScanSnap Home | AirScap (B2) |
|---|---|---|---|
| 16 | token | MAC PC + `0000` | MAC NAS + `0000` (`AIRSCAP_TOKEN=mac`) |
| 32 | interface-versie | `0x0100` | `0x0100` |
| 34 | appwaarde (KeepAlive) | **`0x1e`** | `0x05` |
| 36 | modus | 5, later 0 (beide geaccepteerd) | 0 |
| 40 | wachtwoordvlag | **0** | 1 (sinds C1 instelbaar: 0) |
| 52–99 | identity | leeg | 12 cijfers (sinds C1 instelbaar: leeg) |
| 100–106 | datum/tijd | lokale tijd van de PC | lokale tijd NAS |
| 108 | host-ID | dat van de gebruiker | hetzelfde (`AIRSCAP_HOST_ID`) |
| 116 | tijdzone | **`0x00007080`** | `0xFFFF8170` |
| 120–383 | vlag en blok | nullen | nullen |

Tijdzone: de VM stond op Pacific-tijd (13:32 lokaal = 21:32 UTC). Offset 116 is dus het verschil met UTC in seconden (UTC = lokaal + waarde): PST +28800 = `0x7080`, Japan −32400 = `0xFFFF8170`, Nederland in de winter −3600 = `0xFFFFF1F0`. AirScap combineert nu Nederlandse tijd met de Japanse waarde (10 uur fout). Bij de iX500 maakte dat niet uit.

Het geaccepteerde pakket staat geanonimiseerd in `internal/vens/reserve_ssh_capture_test.go`; de test laat zien dat AirScap (met `AIRSCAP_RESERVE_PASSWORD=off`, modus 5) alleen nog op offset 34 en 116–119 afwijkt.

### 10.4 Overige pakketten uit de opname

- **Zoeken (UDP 52217), ScanSnap Home:** elke 5 s twee pakketten van 32 bytes, `VENS` en `ssNR`: offset 8 IP PC, 12 token, 22 `0x00ff`, 24 `0x0010` (VENS) of `0x0100` (ssNR). AirScap zet op 22 de clientpoort; de scanner antwoordt toch (naar de bronpoort).
- **Hartslag ScanSnap Home:** alleen **na** `RESERVE`, en als `ssNR` met offset 4 = 1 en `0x0100` op 24. Antwoord van de scanner: 12 bytes `ssNR 8001 0000 …`. **AirScap stuurt al vóór `RESERVE` elke 0,5 s een `VENS`-hartslag** (offset 4 = 1, `0x0010`).
- **UDP 53220, code `0x23`** (48 bytes, broadcast): 0 lengte, 4 `ssNR`, 8 code, 12 `2`, 16 IP scanner, 20 MAC scanner + `0000`, 28 host-ID van de gekozen gebruiker. Drie keer met 0,5 s ertussen. Proef A uit §8.6 is hiermee gedaan.
- **UDP 55265, code `0x01`** naar de PC (48 bytes): 12 `3`, 16 IP scanner, 20 MAC scanner + `0000`. Drie keer.
- **RELEASE (`0x12`)**: 32 bytes, offset 24 actie (1). Antwoord 16 bytes, status op 8. AirScap bouwt precies hetzelfde pakket (test `internal/vens/release_ssnr_test.go`).

### 10.5 Proeven en resultaten (steeds één poging na uit/aan, ScanSnap Home dicht)

| Proef | Wijziging t.o.v. B2 | Resultaat |
|---|---|---|
| C1 | `RESERVE` zonder wachtwoord (vlag 0, geen identity): `AIRSCAP_RESERVE_PASSWORD=off` | **-7** (zelfde antwoord: `…fffffff9 01000000 …`) |
| C2 | als C1, plus RELEASE actie 1 vlak vóór `RESERVE`: `AIRSCAP_RESERVE_RELEASE=on` | scanner **sluit de verbinding** na de RELEASE (EOF, geen antwoord); `RESERVE` niet verstuurd |

Na elke weigering antwoordt de scanner ca. 1,5 min niet op zoekverzoeken, tot hij uit en aan is gezet; één poging per keer laat hem verder heel.

### 10.6 Duiding en volgende stap

- De RELEASE van C2 is op het token na gelijk aan die van ScanSnap Home, maar wordt met EOF beantwoord. Eerder kreeg een `RESERVE` met `VENS`-magic ook EOF. **De scanner weigert dus vermoedelijk de client of het token zelf, nog vóór hij naar de inhoud van `RESERVE` kijkt.** -7 is een code die ScanSnap Home niet kent; die komt het dus nooit tegen. (Afleiding, niet bewezen.)
- Verschillen in de toestand vóór de RELEASE/`RESERVE`:
  1. AirScap stuurt vanaf het zoeken elke 0,5 s een **`VENS`-hartslag** met token; ScanSnap Home stuurt vóór `RESERVE` geen hartslag.
  2. ScanSnap Home stuurt eerst **`0x41`/`0x1002`** (user_id, IP, poort) en `0x41`/`0x0001`. Mogelijk moet het IP van de client bij de gebruiker/het host-ID geregistreerd zijn.
- **Volgende proef C3 (geen schrijfopdracht):** als C2, maar zonder hartslag vóór `RESERVE` (pas na een geslaagde `RESERVE`, en dan als `ssNR`). Krijgt de RELEASE nu wel een antwoord, dan was de `VENS`-hartslag het probleem.
- **Daarna C4 (schrijfopdracht, alleen met uitdrukkelijke toestemming van de gebruiker):** `0x41`/`0x1002` met de `current_user_id` van de gebruiker en het IP van de NAS, vóór RELEASE/`RESERVE`. ScanSnap Home schrijft bij elke verbinding zijn eigen IP weer terug, dus de VM herstelt zich vanzelf; zeker is dat niet.
- Daarna eventueel: appwaarde `0x1e` (offset 34), tijdzone (offset 116).

### 10.7 Stand van de code (branch `ix1500-reserve-hostid`)

| Instelling (Portainer-variabele → omgevingsvariabele) | Wat | Commit |
|---|---|---|
| `HOST_ID` → `AIRSCAP_HOST_ID` | host-ID (16 hex, `SingleModeID`) | eerder |
| `TOKEN_MODE=mac` → `AIRSCAP_TOKEN` | token = MAC NAS + `0000` | eerder |
| `RESERVE_PASSWORD=off` → `AIRSCAP_RESERVE_PASSWORD` | C1 | `c0a2bc8` |
| `RESERVE_RELEASE=on` → `AIRSCAP_RESERVE_RELEASE` | C2 | `11ac0b8` |
| `HEARTBEAT=after` → `AIRSCAP_HEARTBEAT` | C3: geen hartslag vóór `RESERVE`, daarna een `ssNR`-hartslag | zie git log |

Alles werkt alleen bij `ssNR`; de iX500 krijgt hetzelfde als vroeger (tests). De CI bouwt bij elke push `ghcr.io/allergoloog/airscap:ix1500-reserve-hostid`. In Portainer na een push: stack bijwerken met **Re-pull image**, en controleren met `env | grep AIRSCAP_` in de console en de `… for ssNR scanners`-regels bovenaan de log. Let op: in de compose-file staat `AIRSCAP_X: ${X:-}`; de variabele in Portainer heet dus zonder `AIRSCAP_`.

De productiestack draait met poort 8091 en `LOG_LEVEL=debug`. Werkwijze per proef: ScanSnap Home in de VM dicht → scanner uit/aan → stack bijwerken → log vanaf `reserve request`/`register request` tot `pairing …` bekijken.
