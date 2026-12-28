# tplink-switch-finder

[English version](README.md)

Findet TP-Link Easy Smart Switches (z. B. den TL-SG108E) im Netzwerk, wenn du ihre IP-Adresse oder ihr Subnetz nicht mehr kennst.

Das Skript verschickt einen Discovery-Broadcast, wie ihn auch die Software von TP-Link nutzt, und zeigt an, was jeder Switch über sich meldet, darunter IP-Adresse, Netzmaske und DHCP-Status. Dein Rechner braucht dafür keine Adresse im Subnetz des Switches. Auch das Passwort des Switches brauchst du nicht, und an den Einstellungen ändert das Skript nichts.

## Voraussetzungen

- Linux
- Python 3.8 oder neuer, keine weiteren Pakete
- Root-Rechte, weil das Skript Raw Sockets verwendet
- eine Kabelverbindung ins selbe Netzwerksegment wie der Switch (Broadcasts gehen nicht über Router oder VLAN-Grenzen hinweg)

## Verwendung

Zuerst den Namen der Netzwerkschnittstelle nachsehen:

```bash
ip -br link
```

Dann das Skript mit diesem Namen starten, hier `eth0`:

```bash
sudo python3 find_switch.py eth0
```

Die Ausgabe sieht so aus (Beispielwerte):

```text
Searching for switches on eth0 ...

  Model       TL-SG108E
  Name        office-switch
  MAC         02:00:00:12:34:56
  IP address  192.0.2.10
  Netmask     255.255.255.0
  Gateway     192.0.2.1
  DHCP        off
```

Die Suche dauert etwa fünf Sekunden. Der Exit-Code ist 0, wenn etwas gefunden wurde, sonst 1.

### Weboberfläche öffnen

Liegt der Switch in einem anderen Subnetz, gib deinem Rechner vorübergehend eine freie Adresse aus diesem Subnetz. Für den Switch von oben:

```bash
sudo ip addr add 192.0.2.50/24 dev eth0
```

Danach kannst du `http://192.0.2.10` im Browser öffnen. So entfernst du die Adresse wieder:

```bash
sudo ip addr del 192.0.2.50/24 dev eth0
```

### Wenn kein Switch antwortet

Verbinde den Rechner per Kabel direkt mit dem Switch und versuch es noch einmal. Hilft das nicht, durchsucht `--arp` ein oder mehrere Subnetze nach Geräten aller Art:

```bash
sudo python3 find_switch.py eth0 --arp 192.168.0.0/24 192.168.1.0/24
```

Das listet IP- und MAC-Adresse aller Geräte auf, die antworten. Ein Subnetz darf höchstens /20 groß sein (4096 Adressen), ein /24 dauert ein paar Sekunden.

## Hinweise

Verwende das Skript nur in Netzwerken, die du scannen darfst.

Die Protokolldetails und die Schlüsseltabelle stammen aus [pklaus/smrt](https://github.com/pklaus/smrt).

Dies ist ein inoffizielles Projekt ohne Verbindung zu TP-Link.

## Lizenz

[MIT](LICENSE)
