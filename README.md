# arp-scan

scans your local network and maps every device on it. shows IP addresses, MAC addresses, and vendor names so you actually know what's connected to your network instead of just guessing.

way cleaner output than running nmap with `-sn` and trying to make sense of its wall of text.

## what it does

- sends ARP requests across your subnet
- resolves each MAC address to a vendor/manufacturer name
- optionally guesses device type (router, phone, IoT, etc.)
- shows your own IP highlighted so you don't confuse yourself
- can export results to CSV or JSON

## install

you need python 3 and a couple packages. parrot already has python so you're good there.

```
pip3 install scapy colorama
```

or just use the requirements file:

```
pip3 install -r requirements.txt
```

scapy needs raw socket access to send ARP packets. that means you run this as root. there's no way around it — that's just how ARP works at the OS level.

## usage

basic scan of whatever network you're on:

```
sudo python3 arp_scan.py
```

scan a specific subnet:

```
sudo python3 arp_scan.py -t 192.168.0.0/24
```

show device type guesses (router, phone, IoT, etc.):

```
sudo python3 arp_scan.py --type
```

save results to a file:

```
sudo python3 arp_scan.py -o results.csv
sudo python3 arp_scan.py -o results.json
```

increase timeout if you're on a slow network or missing devices:

```
sudo python3 arp_scan.py -T 5 -r 3
```

quiet mode (just the table, no extra output):

```
sudo python3 arp_scan.py -q
```

## example output

```
scanning 192.168.1.0/24...
scan completed in 2.3s

found 7 devices on the network

  IP             MAC                Vendor           Hostname
  ────────────   ─────────────────  ────────────     ──────────────
  192.168.1.1    A4:2B:B0:12:34:56  TP-Link          router.local
  192.168.1.50   3C:15:C2:AB:CD:EF  Apple            ryans-macbook.local
  192.168.1.52   F0:B4:29:11:22:33  Xiaomi           -
  192.168.1.100  DC:A6:32:44:55:66  Raspberry Pi     pihole.local
  192.168.1.105  24:0A:C4:78:9A:BC  Espressif        -
  192.168.1.110  00:50:56:AA:BB:CC  VMware           kali-vm.local
  192.168.1.150  5C:49:7D:DD:EE:FF  Samsung          galaxy-s23
```

the green one is you. yellow means the vendor is unknown (might want to look into that).

## vendor database

the script has about 200 common vendors built in. covers most stuff you'd see on a home or office network — apple, samsung, tp-link, cisco, raspberry pi, espressif, etc.

if you want more coverage, it'll also try to load the IEEE OUI database from common locations:
- `/usr/share/nmap/nmap-mac-prefixes` (installed with nmap)
- `/usr/share/ieee-data/oui.txt`
- `./oui.txt` in the same directory as the script

having nmap installed gives you the best vendor coverage.

## all options

```
-t, --target     target subnet (default: auto-detect your current network)
-T, --timeout    timeout in seconds for ARP responses (default: 3)
-r, --retry      number of retries (default: 2)
--type           show device type guesses
-o, --output     save results to file (.csv or .json)
-q, --quiet      only show the table
```

## notes

- runs on linux only (ARP scanning with scapy doesn't work on windows)
- needs root because raw sockets
- only works for devices on your local subnet — can't ARP scan across routers
- some devices might not respond to ARP within the timeout, bump it up with -T if you're missing stuff
