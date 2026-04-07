from scapy.all import sniff

def analyze_packet(packet):
    print("\n📦 Packet Captured")

    if packet.haslayer("IP"):
        ip_layer = packet["IP"]
        print(f"Source IP: {ip_layer.src}")
        print(f"Destination IP: {ip_layer.dst}")

    if packet.haslayer("TCP"):
        tcp_layer = packet["TCP"]
        print(f"Protocol: TCP | Port: {tcp_layer.dport}")

    elif packet.haslayer("UDP"):
        udp_layer = packet["UDP"]
        print(f"Protocol: UDP | Port: {udp_layer.dport}")

    else:
        print("Protocol: Other")

    print("-" * 40)


if __name__ == "__main__":
    print("🔍 Starting Packet Capture...\n")
    sniff(prn=analyze_packet, count=10)