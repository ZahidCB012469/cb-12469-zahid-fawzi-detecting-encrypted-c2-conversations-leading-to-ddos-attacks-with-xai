import os
from collections import defaultdict
from scapy.all import PcapReader, IP, TCP, UDP
import pandas as pd

def fast_count(pcap_path):
    reader = PcapReader(pcap_path)
    flows = defaultdict(lambda: {'fwd':0, 'bwd':0, 'start':None, 'last':None})
    completed = []
    
    for packet in reader:
        if IP in packet:
            if TCP in packet: proto = 'TCP'; sport = packet[TCP].sport; dport = packet[TCP].dport
            elif UDP in packet: proto = 'UDP'; sport = packet[UDP].sport; dport = packet[UDP].dport
            else: continue
            
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            timestamp = float(packet.time)
            
            if (src_ip, sport) < (dst_ip, dport): direction = 'fwd'; key = (src_ip, dst_ip, sport, dport, proto)
            else: direction = 'bwd'; key = (dst_ip, src_ip, dport, sport, proto)
            
            f = flows[key]
            if f['start'] is None:
                f['start'] = timestamp
                f['last'] = timestamp
            elif timestamp - f['last'] > 120.0:
                completed.append(f.copy())
                f['fwd'] = 0; f['bwd'] = 0; f['start'] = timestamp; f['last'] = timestamp
            else:
                f['last'] = timestamp
            f[direction] += 1

    for f in flows.values():
        if f['fwd'] > 0 or f['bwd'] > 0:
            completed.append(f)
            
    print(f"File: {os.path.basename(pcap_path)}")
    print(f"Total RAW timed flows: {len(completed)}")
    df = pd.DataFrame(completed)
    df['total'] = df['fwd'] + df['bwd']
    print(f"Valid (3 <= pkts <= 5000): {len(df[(df['total'] >= 3) & (df['total'] <= 5000)])}")

fast_count('/home/ioht22/contiki-ng/FYP/pcaps/iot23/amazon_echo_benign.pcap')
fast_count('/home/ioht22/contiki-ng/FYP/benign pcaps/2018-10-25-14-06-32-192.168.1.132.pcap')
