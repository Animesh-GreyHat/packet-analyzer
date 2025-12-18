from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
from datetime import datetime

def packet_analyzer(packet):
    print("\n" + "="*60)
    print("Packet Captured At:", datetime.now())

    if IP in packet:
        ip_layer = packet[IP]
        print(f"Source IP      : {ip_layer.src}")
        print(f"Destination IP : {ip_layer.dst}")
        print(f"Protocol       : {ip_layer.proto}")

        if TCP in packet:
            print("Protocol Type  : TCP")
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")

        elif UDP in packet:
            print("Protocol Type  : UDP")
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        elif ICMP in packet:
            print("Protocol Type  : ICMP")

        # Payload
        if packet.haslayer(TCP) and bytes(packet[TCP].payload):
            payload = bytes(packet[TCP].payload)
            print("Payload Data   :", payload[:50])

    else:
        print("Non-IP Packet")

def start_sniffing():
    print("🚀 Packet Sniffer Started (Press CTRL+C to stop)")
    sniff(prn=packet_analyzer, store=False)

if __name__ == "__main__":
    start_sniffing()
