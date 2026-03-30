#!/usr/bin/env python3

import argparse
import sys
import os
import socket
import re
from datetime import datetime

try:
    from scapy.all import ARP, Ether, srp, conf
except ImportError:
    print("you need scapy installed. run: pip3 install scapy")
    sys.exit(1)

try:
    from colorama import Fore, Style, init
    init()
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''

# common MAC vendor prefixes. not every vendor on earth but covers
# like 95% of what you'll actually see on a home/office network.
# first 3 octets (uppercase) -> vendor name
VENDORS = {
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "00:05:69": "VMware",
    "00:1C:14": "VMware",
    "00:1A:A0": "Dell",
    "00:25:B5": "Dell",
    "00:14:22": "Dell",
    "F8:DB:88": "Dell",
    "D4:BE:D9": "Dell",
    "00:1E:C9": "Dell",
    "18:03:73": "Dell",
    "B0:83:FE": "Dell",
    "34:17:EB": "Dell",
    "3C:D9:2B": "HP",
    "00:1A:4B": "HP",
    "00:1F:29": "HP",
    "00:25:B3": "HP",
    "94:57:A5": "HP",
    "D4:C9:EF": "HP",
    "A0:D3:C1": "HP",
    "38:63:BB": "HP",
    "B4:B5:2F": "HP",
    "AC:16:2D": "HP",
    "00:00:0C": "Cisco",
    "00:1B:D4": "Cisco",
    "00:26:0B": "Cisco",
    "F4:CF:E2": "Cisco",
    "00:50:0F": "Cisco",
    "5C:50:15": "Cisco",
    "68:86:A7": "Cisco",
    "BC:16:65": "Cisco",
    "00:23:69": "Cisco",
    "44:2B:03": "Cisco",
    "D8:B1:90": "Cisco Meraki",
    "00:18:0A": "Cisco Meraki",
    "AC:17:C8": "Cisco Meraki",
    "AA:BB:CC": "Test/Virtual",
    "08:00:27": "VirtualBox",
    "0A:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "00:16:3E": "Xen",
    "00:15:5D": "Hyper-V",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    "D8:3A:DD": "Raspberry Pi",
    "2C:CF:67": "Raspberry Pi",
    "00:1E:06": "WIBRAIN",
    "F0:B4:29": "Xiaomi",
    "64:B4:73": "Xiaomi",
    "28:6C:07": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "7C:49:EB": "Xiaomi",
    "9C:99:A0": "Xiaomi",
    "34:CE:00": "Xiaomi",
    "50:64:2B": "Amazon",
    "F0:D2:F1": "Amazon",
    "74:C2:46": "Amazon",
    "84:D6:D0": "Amazon",
    "68:54:FD": "Amazon",
    "44:65:0D": "Amazon",
    "FC:65:DE": "Amazon",
    "AC:63:BE": "Amazon",
    "A4:08:EA": "Murata (Nintendo)",
    "00:09:BF": "Nintendo",
    "00:17:AB": "Nintendo",
    "00:19:FD": "Nintendo",
    "00:1F:32": "Nintendo",
    "00:22:AA": "Nintendo",
    "00:22:D7": "Nintendo",
    "00:23:31": "Nintendo",
    "00:24:F3": "Nintendo",
    "00:25:A7": "Nintendo",
    "2C:10:C1": "Nintendo",
    "34:AF:2C": "Nintendo",
    "40:D2:8A": "Nintendo",
    "58:BD:A3": "Nintendo",
    "78:A2:A0": "Nintendo",
    "7C:BB:8A": "Nintendo",
    "8C:CD:E8": "Nintendo",
    "98:B6:E9": "Nintendo",
    "9C:E6:35": "Nintendo",
    "A4:C0:E1": "Nintendo",
    "B8:AE:6E": "Nintendo",
    "CC:FB:65": "Nintendo",
    "E0:0C:7F": "Nintendo",
    "E8:4E:CE": "Nintendo",
    "AC:DE:48": "Apple",
    "3C:15:C2": "Apple",
    "04:0C:CE": "Apple",
    "14:99:E2": "Apple",
    "24:A0:74": "Apple",
    "28:6A:BA": "Apple",
    "3C:E0:72": "Apple",
    "48:D7:05": "Apple",
    "54:26:96": "Apple",
    "5C:F7:E6": "Apple",
    "60:03:08": "Apple",
    "68:5B:35": "Apple",
    "70:56:81": "Apple",
    "78:7B:8A": "Apple",
    "80:E6:50": "Apple",
    "88:66:A5": "Apple",
    "8C:85:90": "Apple",
    "98:01:A7": "Apple",
    "A4:B1:97": "Apple",
    "A8:66:7F": "Apple",
    "B0:65:BD": "Apple",
    "BC:52:B7": "Apple",
    "C8:2A:14": "Apple",
    "D4:61:9D": "Apple",
    "DC:2B:2A": "Apple",
    "E0:5F:45": "Apple",
    "F0:18:98": "Apple",
    "F4:5C:89": "Apple",
    "FC:25:3F": "Apple",
    "30:35:AD": "Apple",
    "F8:FF:C2": "Apple",
    "A0:99:9B": "Apple",
    "20:78:F0": "Apple",
    "F0:B0:14": "Samsung",
    "00:1E:E2": "Samsung",
    "00:21:19": "Samsung",
    "00:26:37": "Samsung",
    "14:49:E0": "Samsung",
    "34:C3:AC": "Samsung",
    "50:01:BB": "Samsung",
    "5C:49:7D": "Samsung",
    "64:B5:C6": "Samsung",
    "78:AB:BB": "Samsung",
    "84:25:DB": "Samsung",
    "8C:77:12": "Samsung",
    "94:01:C2": "Samsung",
    "A8:06:00": "Samsung",
    "BC:44:86": "Samsung",
    "C0:BD:D1": "Samsung",
    "C4:73:1E": "Samsung",
    "D0:25:98": "Samsung",
    "E4:7C:F9": "Samsung",
    "F8:04:2E": "Samsung",
    "FC:F1:36": "Samsung",
    "CC:29:F5": "Google",
    "54:60:09": "Google",
    "F4:F5:D8": "Google",
    "30:FD:38": "Google",
    "A4:77:33": "Google",
    "94:EB:2C": "Google",
    "00:1A:11": "Google",
    "3C:5A:B4": "Google",
    "F8:8F:CA": "Google",
    "DC:56:E7": "Sonos",
    "00:0E:58": "Sonos",
    "48:A6:B8": "Sonos",
    "5C:AA:FD": "Sonos",
    "78:28:CA": "Sonos",
    "B8:E9:37": "Sonos",
    "34:7E:5C": "Sonos",
    "54:2A:1B": "Sonos",
    "00:1D:C9": "GainSpan (IoT)",
    "60:01:94": "Espressif (ESP8266/ESP32)",
    "24:0A:C4": "Espressif (ESP8266/ESP32)",
    "24:62:AB": "Espressif (ESP8266/ESP32)",
    "30:AE:A4": "Espressif (ESP8266/ESP32)",
    "A4:CF:12": "Espressif (ESP8266/ESP32)",
    "CC:50:E3": "Espressif (ESP8266/ESP32)",
    "84:F3:EB": "Espressif (ESP8266/ESP32)",
    "AC:67:B2": "Espressif (ESP8266/ESP32)",
    "B4:E6:2D": "Espressif (ESP8266/ESP32)",
    "BC:DD:C2": "Espressif (ESP8266/ESP32)",
    "18:FE:34": "Espressif (ESP8266/ESP32)",
    "EC:FA:BC": "Espressif (ESP8266/ESP32)",
    "2C:3A:E8": "Espressif (ESP8266/ESP32)",
    "00:13:46": "TP-Link",
    "14:CC:20": "TP-Link",
    "30:B5:C2": "TP-Link",
    "50:C7:BF": "TP-Link",
    "60:E3:27": "TP-Link",
    "64:70:02": "TP-Link",
    "78:44:76": "TP-Link",
    "90:F6:52": "TP-Link",
    "A4:2B:B0": "TP-Link",
    "B0:4E:26": "TP-Link",
    "C0:25:E9": "TP-Link",
    "D8:0D:17": "TP-Link",
    "EC:08:6B": "TP-Link",
    "F4:F2:6D": "TP-Link",
    "C8:3A:35": "Tenda",
    "00:26:18": "ASUSTek",
    "00:1A:92": "ASUSTek",
    "1C:87:2C": "ASUSTek",
    "2C:56:DC": "ASUSTek",
    "50:46:5D": "ASUSTek",
    "60:45:CB": "ASUSTek",
    "74:D0:2B": "ASUSTek",
    "AC:22:0B": "ASUSTek",
    "B0:6E:BF": "ASUSTek",
    "C8:60:00": "ASUSTek",
    "04:D4:C4": "ASUSTek",
    "08:60:6E": "ASUSTek",
    "20:CF:30": "ASUSTek",
    "38:D5:47": "ASUSTek",
    "40:B0:76": "ASUSTek",
    "00:24:01": "Netgear",
    "00:1F:33": "Netgear",
    "20:0C:C8": "Netgear",
    "28:C6:8E": "Netgear",
    "44:94:FC": "Netgear",
    "6C:B0:CE": "Netgear",
    "84:1B:5E": "Netgear",
    "9C:3D:CF": "Netgear",
    "B0:7F:B9": "Netgear",
    "C4:04:15": "Netgear",
    "E4:F4:C6": "Netgear",
    "E8:FC:AF": "Netgear",
    "00:18:E7": "Linksys",
    "00:1A:70": "Linksys",
    "20:AA:4B": "Linksys",
    "C0:56:27": "Linksys",
    "58:D5:6E": "Linksys",
    "14:91:82": "Linksys",
    "C0:A0:BB": "D-Link",
    "00:22:B0": "D-Link",
    "1C:7E:E5": "D-Link",
    "28:10:7B": "D-Link",
    "34:08:04": "D-Link",
    "84:C9:B2": "D-Link",
    "B8:A3:86": "D-Link",
    "F0:7D:68": "D-Link",
    "00:50:43": "Marvell",
    "20:02:AF": "Intel",
    "3C:97:0E": "Intel",
    "48:51:B7": "Intel",
    "5C:87:9C": "Intel",
    "68:05:CA": "Intel",
    "7C:5C:F8": "Intel",
    "8C:8D:28": "Intel",
    "A4:4C:C8": "Intel",
    "B4:96:91": "Intel",
    "C8:5B:76": "Intel",
    "E8:B1:FC": "Intel",
    "F8:63:3F": "Intel",
    "00:0E:C6": "Realtek",
    "00:E0:4C": "Realtek",
    "48:5B:39": "Realtek",
    "52:54:00": "Realtek/QEMU",
    "80:CE:62": "Realtek",
    "D8:EC:5E": "Realtek",
    "FC:AA:14": "Realtek",
    "00:24:D7": "Intel",
    "F0:79:59": "Intel",
    "1C:69:7A": "Intel",
    "34:E1:2D": "Intel",
    "04:EA:56": "Intel",
    "80:86:F2": "Intel",
    "A0:36:9F": "Intel",
    "00:1B:21": "Intel",
    "3C:A0:67": "Liteon (various laptops)",
    "74:E5:F9": "Liteon (various laptops)",
    "9C:B6:D0": "Rivet Networks (Killer NIC)",
    "44:85:00": "Intel (Killer)",
    "00:FC:8B": "Motorola",
    "02:00:00": "Xerox (likely spoofed)",
    "FF:FF:FF": "Broadcast",
}

# some extra OUI data loaded from file if available
EXTRA_VENDORS = {}


def get_vendor(mac):
    """look up vendor name from MAC address"""
    prefix = mac.upper()[:8]

    if prefix in VENDORS:
        return VENDORS[prefix]
    if prefix in EXTRA_VENDORS:
        return EXTRA_VENDORS[prefix]

    return "Unknown"


def get_hostname(ip):
    """try to reverse-resolve the IP to a hostname"""
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return "-"


def get_local_subnet():
    """figure out what subnet we're on"""
    try:
        # scapy can tell us the default interface and its network
        iface = conf.iface
        # get the IP of the default interface
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()

        # assume /24 because that's what 99% of home networks are
        parts = local_ip.split('.')
        subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        return subnet, local_ip
    except Exception as e:
        print(f"couldn't figure out your subnet: {e}")
        sys.exit(1)


def scan(target, timeout=3, retry=2):
    """send ARP requests and collect responses"""
    arp = ARP(pdst=target)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    # suppress scapy's output
    conf.verb = 0

    result = srp(packet, timeout=timeout, retry=retry, verbose=0)[0]

    devices = []
    for sent, received in result:
        devices.append({
            'ip': received.psrc,
            'mac': received.hwsrc.upper(),
            'vendor': get_vendor(received.hwsrc),
            'hostname': get_hostname(received.psrc)
        })

    # sort by IP
    devices.sort(key=lambda d: [int(x) for x in d['ip'].split('.')])
    return devices


def identify_device_type(vendor):
    """try to guess what kind of device this is based on vendor"""
    vendor_lower = vendor.lower()

    if any(x in vendor_lower for x in ['router', 'tp-link', 'netgear', 'linksys', 'asus', 'd-link', 'cisco', 'ubiquiti', 'tenda']):
        return "Router/AP"
    elif any(x in vendor_lower for x in ['apple']):
        return "Apple Device"
    elif any(x in vendor_lower for x in ['samsung']):
        return "Samsung Device"
    elif any(x in vendor_lower for x in ['google']):
        return "Google Device"
    elif any(x in vendor_lower for x in ['amazon']):
        return "Amazon/Echo"
    elif any(x in vendor_lower for x in ['raspberry']):
        return "Raspberry Pi"
    elif any(x in vendor_lower for x in ['esp', 'espressif']):
        return "IoT Device"
    elif any(x in vendor_lower for x in ['sonos']):
        return "Sonos Speaker"
    elif any(x in vendor_lower for x in ['vmware', 'virtualbox', 'qemu', 'kvm', 'xen', 'hyper-v']):
        return "Virtual Machine"
    elif any(x in vendor_lower for x in ['xbox', 'sony', 'nintendo', 'playstation']):
        return "Game Console"
    elif any(x in vendor_lower for x in ['intel', 'realtek', 'liteon', 'killer', 'rivet', 'dell', 'hp', 'marvell']):
        return "PC/Laptop"
    elif any(x in vendor_lower for x in ['xiaomi']):
        return "Xiaomi Device"
    elif any(x in vendor_lower for x in ['motorola']):
        return "Motorola"
    elif vendor == "Unknown":
        return "?"
    else:
        return "Other"


def load_oui_file():
    """check if there's an OUI file we can use for extended lookups"""
    global EXTRA_VENDORS
    oui_paths = [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), 'oui.txt'),
        '/usr/share/nmap/nmap-mac-prefixes',
        '/usr/share/ieee-data/oui.txt',
        '/usr/share/misc/oui.txt',
    ]

    for path in oui_paths:
        if os.path.exists(path):
            try:
                with open(path, 'r', errors='ignore') as f:
                    for line in f:
                        line = line.strip()
                        if '(hex)' in line:
                            parts = line.split('(hex)')
                            if len(parts) == 2:
                                mac_prefix = parts[0].strip().replace('-', ':').upper()
                                vendor_name = parts[1].strip()
                                EXTRA_VENDORS[mac_prefix] = vendor_name
                        elif '\t' in line and len(line.split('\t')[0]) == 6:
                            # nmap format: AABBCC\tVendor Name
                            parts = line.split('\t', 1)
                            mac_raw = parts[0].strip().upper()
                            if len(mac_raw) == 6 and all(c in '0123456789ABCDEF' for c in mac_raw):
                                mac_prefix = f"{mac_raw[0:2]}:{mac_raw[2:4]}:{mac_raw[4:6]}"
                                EXTRA_VENDORS[mac_prefix] = parts[1].strip()
                return
            except Exception:
                continue


def print_results(devices, local_ip, show_type=False):
    """print the scan results in a nice table"""
    if not devices:
        print(f"\n{Fore.YELLOW}no devices found. either your network is empty or something went wrong.{Style.RESET_ALL}")
        return

    # figure out column widths
    ip_width = max(len(d['ip']) for d in devices)
    mac_width = 17  # MAC addresses are always 17 chars
    vendor_width = max(len(d['vendor']) for d in devices)
    host_width = max(len(d['hostname']) for d in devices)

    ip_width = max(ip_width, 12)
    vendor_width = max(vendor_width, 8)
    host_width = max(host_width, 10)
    host_width = min(host_width, 35)

    print(f"\n{Fore.CYAN}{Style.BRIGHT}found {len(devices)} devices on the network{Style.RESET_ALL}\n")

    # header
    header = f"  {'IP':<{ip_width}}   {'MAC':<{mac_width}}   {'Vendor':<{vendor_width}}   {'Hostname':<{host_width}}"
    if show_type:
        header += f"   {'Type':<15}"
    print(f"{Style.BRIGHT}{header}{Style.RESET_ALL}")
    print(f"  {'─' * ip_width}   {'─' * mac_width}   {'─' * vendor_width}   {'─' * host_width}", end="")
    if show_type:
        print(f"   {'─' * 15}", end="")
    print()

    for d in devices:
        hostname_display = d['hostname'][:35]
        is_local = d['ip'] == local_ip

        if is_local:
            ip_str = f"{Fore.GREEN}{d['ip']:<{ip_width}}{Style.RESET_ALL}"
            tag = f" {Fore.GREEN}(you){Style.RESET_ALL}"
        elif d['vendor'] == "Unknown":
            ip_str = f"{Fore.YELLOW}{d['ip']:<{ip_width}}{Style.RESET_ALL}"
            tag = ""
        else:
            ip_str = f"{d['ip']:<{ip_width}}"
            tag = ""

        line = f"  {ip_str}   {d['mac']:<{mac_width}}   {d['vendor']:<{vendor_width}}   {hostname_display:<{host_width}}"
        if show_type:
            device_type = identify_device_type(d['vendor'])
            line += f"   {device_type:<15}"
        line += tag
        print(line)

    print()


def export_results(devices, filename, fmt='csv'):
    """save results to a file"""
    if fmt == 'csv':
        with open(filename, 'w') as f:
            f.write("IP,MAC,Vendor,Hostname,Type\n")
            for d in devices:
                device_type = identify_device_type(d['vendor'])
                f.write(f"{d['ip']},{d['mac']},{d['vendor']},{d['hostname']},{device_type}\n")
    elif fmt == 'json':
        import json
        for d in devices:
            d['type'] = identify_device_type(d['vendor'])
        with open(filename, 'w') as f:
            json.dump(devices, f, indent=2)

    print(f"{Fore.GREEN}results saved to {filename}{Style.RESET_ALL}")


def main():
    parser = argparse.ArgumentParser(
        description="scan your local network and map every device with vendor info"
    )
    parser.add_argument('-t', '--target', help='target subnet (default: auto-detect)', default=None)
    parser.add_argument('-T', '--timeout', help='timeout in seconds for ARP responses (default: 3)', type=int, default=3)
    parser.add_argument('-r', '--retry', help='number of retries (default: 2)', type=int, default=2)
    parser.add_argument('--type', help='show device type guesses', action='store_true')
    parser.add_argument('-o', '--output', help='save results to file (csv or json based on extension)')
    parser.add_argument('-q', '--quiet', help='only show the table, no extra info', action='store_true')

    args = parser.parse_args()

    if os.geteuid() != 0:
        print(f"{Fore.RED}you need to run this as root. ARP scanning requires raw socket access.{Style.RESET_ALL}")
        print(f"try: sudo python3 {sys.argv[0]}")
        sys.exit(1)

    # try loading extended vendor database
    load_oui_file()

    if args.target:
        target = args.target
        local_ip = None
        # try to figure out local IP anyway
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
        except Exception:
            pass
    else:
        target, local_ip = get_local_subnet()

    if not args.quiet:
        print(f"\n{Fore.CYAN}scanning {target}...{Style.RESET_ALL}")
        started = datetime.now()

    devices = scan(target, timeout=args.timeout, retry=args.retry)

    if not args.quiet:
        elapsed = (datetime.now() - started).total_seconds()
        print(f"{Fore.CYAN}scan completed in {elapsed:.1f}s{Style.RESET_ALL}")

    print_results(devices, local_ip, show_type=args.type)

    if args.output:
        ext = args.output.rsplit('.', 1)[-1].lower()
        fmt = 'json' if ext == 'json' else 'csv'
        export_results(devices, args.output, fmt)


if __name__ == '__main__':
    main()
