from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from scapy.all import rdpcap, ARP, ICMP, TCP, UDP
import xml.etree.ElementTree as ET
import tempfile, os

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.post("/analyze-pcap")
async def analyze_pcap(file: UploadFile = File(...)):
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(await file.read())
        tmp_path = tmp.name

    packets = rdpcap(tmp_path)
    os.remove(tmp_path)

    counts = {"ARP": 0, "ICMP": 0, "TCP": 0, "UDP": 0, "Other": 0}
    conversations = set()

    for pkt in packets:
        if pkt.haslayer(ARP):
            counts["ARP"] += 1
        elif pkt.haslayer(ICMP):
            counts["ICMP"] += 1
        elif pkt.haslayer(TCP):
            counts["TCP"] += 1
        elif pkt.haslayer(UDP):
            counts["UDP"] += 1
        else:
            counts["Other"] += 1

        if pkt.haslayer("IP"):
            conversations.add(f"{pkt['IP'].src} -> {pkt['IP'].dst}")

    return {
        "filename": file.filename,
        "total_packets": len(packets),
        "protocols": counts,
        "communication_paths": list(conversations),
    }

@app.post("/analyze-nmap")
async def analyze_nmap(file: UploadFile = File(...)):
    content = await file.read()
    root = ET.fromstring(content)
    open_ports = []

    for port in root.findall(".//port"):
        state = port.find("state").attrib.get("state")
        if state == "open":
            port_id = port.attrib.get("portid")
            service = port.find("service")
            svc_name = service.attrib.get("name", "unknown") if service is not None else "unknown"
            product = service.attrib.get("product", "") if service is not None else ""
            open_ports.append({
                "port": f"{port_id}/tcp",
                "service": svc_name,
                "version": product,
                "encrypted": "Yes (SSH)" if port_id == "22" else "No (Cleartext)",
                "threat": "SSH Brute-Force" if port_id == "22" else "HTTP Credential Sniffing"
            })

    return {"open_ports": open_ports}
