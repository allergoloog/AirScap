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

### 4c. Besturingspoort 53219: aanmelden, opdracht `0x41`, subopdracht `0x0210`

Verzoek, in twee TCP-segmenten:

Kop (36 bytes):
```
000000ba 73734e52 00000041 00000000   totaal 186, ssNR, opdracht 0x41, 0
00000000 00000000 00000000 00000000   token 0, 0
00000096                              lengte van wat volgt: 150
```
Gegevens (150 bytes): een subkop van 16 bytes en daarna JSON (134 bytes):
```
02 10 00 00  00 00 00 00  00 00 00 00  96 00 00 00     subopdracht 0x0210(?), lengte 150 LE
{"version":1,"function_level":2,"current_user_id":"<32 hex>","host_address":"<IP client>","host_port":55265}
```
- `current_user_id` is een vaste ID per computer/gebruiker in ScanSnap Home (32 hex-tekens, zonder streepjes).
- Er wordt **geen wachtwoord** meegestuurd.
- `host_port` 55265 is dezelfde UDP-poort als bij de iX500 voor knopmeldingen.

Antwoord (36 bytes):
```
00000024 73734e52 00000000 00000000   lengte 36, ssNR, status 0
00000000 00000010                     ?, lengte van wat volgt: 16
02 10 00 00  00..00 (12 bytes)        subkop: echo van 0x0210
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
