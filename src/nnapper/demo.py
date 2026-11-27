"""Deterministic child-process simulator. Never opens a network socket."""
from __future__ import annotations
import ipaddress
from pathlib import Path
import sys
import time
import xml.etree.ElementTree as ET

if __package__:
    from .ports import format_scan_ports, group_ports, parse_scan_ports, port_key, port_parts, scan_protocols
else:
    # The runner starts this internal fixture as an isolated Python script.
    from ports import format_scan_ports, group_ports, parse_scan_ports, port_key, port_parts, scan_protocols


def main():
    argv = sys.argv[1:]
    base = Path(argv[argv.index("-oA") + 1])
    spec = argv[argv.index("-p") + 1]
    ip = str(ipaddress.ip_address(argv[-1]))
    ports = parse_scan_ports(spec, scan_protocols(argv))
    groups = group_ports(ports)
    letters = "".join(x[2:] for x in argv if x.startswith("-s") and not x.startswith("--"))
    service = "C" in letters or "V" in letters or "--script" in argv or any(x.startswith("--script=") for x in argv)
    base.parent.mkdir(parents=True, exist_ok=True)
    print("Nnapper DEMO — simulated output; no network traffic", flush=True)
    print("\x1b[36mStarting Nmap simulator\x1b[0m", flush=True)
    print(f"Nmap scan report for {ip}\nHost is up.", flush=True)
    # Keep partial raw output files for a timeout/error, like real interrupted scans.
    for suffix in (".nmap", ".gnmap", ".xml"):
        Path(str(base) + suffix).write_text("Partial demo output\n", encoding="utf-8")
    if not service and ip.endswith(".11") and 443 in ports and len(ports) > 64:
        print("Stats: demo slow batch; waiting for scheduler timeout", flush=True)
        time.sleep(3600)
    if not service and ip.endswith(".12") and 80 in ports:
        print("Simulated scanner failure in the batch containing port 80", flush=True)
        return 2
    time.sleep(0.10 if not service else 0.20)
    states = {}
    for key in ports:
        protocol, number = port_parts(key)
        if protocol == "tcp":
            states[key] = "open" if number in (22, 80, 443, 8800) else "closed"
        else:
            states[key] = ("open" if number == 53 or number == 161 and "V" in letters else
                           "open|filtered" if number in (123, 161) else "filtered" if number == 162 else "closed")
    shown = [key for key in ports if states[key] != "closed"]
    lines = ["PORT      STATE SERVICE"]
    for key in shown:
        protocol, number = port_parts(key)
        name = ("domain" if number == 53 else "ntp" if number == 123 else "snmp") if protocol == "udp" else ("https" if number == 443 else "http" if number in (80, 8800) else "ssh")
        lines.append(f"{str(number) + '/' + protocol:<10}{states[key]:<14}{name}")
        if service and protocol == "tcp" and number == 443:
            lines.extend(["| ssl-cert: Subject: commonName=demo.invalid", "|_This is simulated NSE output"])
        if service and protocol == "udp" and number == 53:
            lines.extend(["| dns-recursion: Simulated service/NSE result", "|_No network traffic was sent"])
    if not shown:
        lines = [f"All {len(ports)} scanned ports on {ip} are closed."]
    text = "\n".join(lines) + "\n\nNmap done: 1 IP address (1 host up) scanned in 0.10 seconds.\n"
    print(text, end="", flush=True)
    Path(str(base) + ".nmap").write_text(text, encoding="utf-8")
    Path(str(base) + ".gnmap").write_text(f"Host: {ip} ()\tPorts: " + ", ".join(f"{port_parts(key)[1]}/{states[key]}/{port_parts(key)[0]}//demo///" for key in shown) + "\n", encoding="utf-8")
    root = ET.Element("nmaprun", scanner="nmap", version="demo")
    for protocol, numbers in groups.items():
        scan_type = "udp" if protocol == "udp" else "syn" if "S" in letters else "connect"
        ET.SubElement(root, "scaninfo", type=scan_type, protocol=protocol, numservices=str(len(numbers)),
                      services=format_scan_ports(port_key(protocol, number) for number in numbers))
    host = ET.SubElement(root, "host")
    ET.SubElement(host, "status", state="up", reason="demo")
    ET.SubElement(host, "address", addr=ip, addrtype="ipv6" if ":" in ip else "ipv4")
    port_node = ET.SubElement(host, "ports")
    closed = [key for key in ports if states[key] == "closed"]
    if closed:
        extra = ET.SubElement(port_node, "extraports", state="closed", count=str(len(closed)))
        for protocol, numbers in group_ports(closed).items():
            ET.SubElement(extra, "extrareasons", reason="reset" if protocol == "tcp" else "port-unreach",
                          count=str(len(numbers)), proto=protocol,
                          ports=format_scan_ports(port_key(protocol, number) for number in numbers))
    for key in shown:
        protocol, number = port_parts(key)
        node = ET.SubElement(port_node, "port", protocol=protocol, portid=str(number))
        ET.SubElement(node, "state", state=states[key], reason="demo")
        ET.SubElement(node, "service", name="demo")
        if service and protocol == "tcp" and number == 443:
            ET.SubElement(node, "script", id="ssl-cert", output="Subject: commonName=demo.invalid; simulated NSE output")
        if service and protocol == "udp" and number == 53:
            ET.SubElement(node, "script", id="dns-recursion", output="Simulated service/NSE result; no network traffic")
    stats = ET.SubElement(root, "runstats")
    ET.SubElement(stats, "finished", time=str(int(time.time())), exit="success")
    ET.SubElement(stats, "hosts", up="1", down="0", total="1")
    ET.ElementTree(root).write(str(base) + ".xml", encoding="utf-8", xml_declaration=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

