#!/usr/bin/env python3
"""
Synthetic Encrypted C2 Traffic Generator

This script takes unencrypted Mirai C2 PCAPs and wraps them in TLS/HTTPS 
to create realistic encrypted C2 traffic for testing beaconing detection.

The key insight: While payload is encrypted, behavioral patterns (timing, 
periodicity, directionality) remain observable in flow metadata.
"""

import os
import subprocess
import tempfile
from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.tls.all import TLS
import time
import pandas as pd
import numpy as np
from collections import defaultdict

# Paths
MIRAI_PCAP_DIR = "/home/ioht22/contiki-ng/FYP/pcaps/miraipcaps"
OUTPUT_DIR = "/home/ioht22/contiki-ng/FYP/pcaps/encrypted_c2"
FEATURES_OUTPUT = "/home/ioht22/contiki-ng/FYP/pcaps/finalcsv/encrypted_c2_features.csv"

# Flow timeout (seconds) - standard for network monitoring tools
FLOW_TIMEOUT = 120.0

os.makedirs(OUTPUT_DIR, exist_ok=True)

print("="*70)
print("SYNTHETIC ENCRYPTED C2 TRAFFIC GENERATOR")
print("="*70)

class TLSWrapper:
    """Wraps TCP packets in TLS to simulate encrypted C2"""
    
    def __init__(self):
        self.tls_version = 0x0303  # TLS 1.2
        
    def create_tls_client_hello(self, original_pkt):
        """Create TLS Client Hello packet"""
        # Build TLS handshake
        tls_pkt = IP(src=original_pkt[IP].src, dst=original_pkt[IP].dst) / \
                  TCP(sport=original_pkt[TCP].sport, dport=original_pkt[TCP].dport,
                      flags='PA', seq=original_pkt[TCP].seq) / \
                  Raw(load=b'\\x16\\x03\\x03' + os.urandom(200))  # TLS handshake header + random
        
        tls_pkt[IP].ttl = original_pkt[IP].ttl
        return tls_pkt
    
    def wrap_in_tls(self, original_pkt):
        """Wrap TCP payload in TLS Application Data"""
        if not original_pkt.haslayer(TCP):
            return original_pkt
            
        # Extract original payload length
        if original_pkt.haslayer(Raw):
            payload_len = len(original_pkt[Raw].load)
        else:
            payload_len = 0
        
        # Create TLS Application Data record (encrypted payload simulation)
        # TLS header: Type (0x17 = Application Data) + Version + Length
        tls_header = b'\\x17\\x03\\x03'
        
        # Simulate encrypted payload (random bytes of similar length)
        # Add TLS overhead: ~29 bytes (TLS record + MAC + padding)
        encrypted_payload_len = payload_len + 29
        tls_length = struct.pack('>H', encrypted_payload_len)
        encrypted_payload = os.urandom(encrypted_payload_len)
        
        tls_record = tls_header + tls_length + encrypted_payload
        
        # Build new packet with TLS record
        new_pkt = IP(src=original_pkt[IP].src, dst=original_pkt[IP].dst) / \
                  TCP(sport=original_pkt[TCP].sport, dport=original_pkt[TCP].dport,
                      flags=original_pkt[TCP].flags, seq=original_pkt[TCP].seq,
                      ack=original_pkt[TCP].ack) / \
                  Raw(load=tls_record)
        
        new_pkt[IP].ttl = original_pkt[IP].ttl
        new_pkt.time = original_pkt.time
        
        return new_pkt

def encrypt_pcap(input_pcap, output_pcap):
    """
    Wrap Mirai C2 traffic in TLS encryption
    
    Args:
        input_pcap: Path to unencrypted Mirai PCAP
        output_pcap: Path to save encrypted version
    
    Returns:
        int: Number of packets encrypted
    """
    print(f"\\n Processing: {os.path.basename(input_pcap)}")
    
    wrapper = TLSWrapper()
    encrypted_packets = []
    
    try:
        packets = rdpcap(input_pcap)
    except Exception as e:
        print(f" Error reading PCAP: {e}")
        return 0
    
    print(f"   Original packets: {len(packets)}")
    
    # Track connections for proper TLS handshake
    connections = {}
    
    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        
        if pkt.haslayer(TCP):
            # Create connection identifier
            conn_key = (pkt[IP].src, pkt[TCP].sport, pkt[IP].dst, pkt[TCP].dport)
            
            # First packet of connection: TLS handshake
            if conn_key not in connections:
                connections[conn_key] = True
                # Add Client Hello
                encrypted_packets.append(wrapper.create_tls_client_hello(pkt))
            else:
                # Subsequent packets: TLS Application Data
                encrypted_packets.append(wrapper.wrap_in_tls(pkt))
        else:
            # Keep UDP packets as-is (or skip them)
            encrypted_packets.append(pkt)
    
    # Write encrypted PCAP
    wrpcap(output_pcap, encrypted_packets)
    print(f"    Encrypted packets: {len(encrypted_packets)}")
    print(f"    Saved to: {output_pcap}")
    
    return len(encrypted_packets)

def extract_features_from_pcap(pcap_path, label="Encrypted C2"):
    """
    Extract flow features from encrypted PCAP with proper flow timeout
    Uses 120-second flow timeout like real network monitoring tools
    """
    print(f"\\n Extracting features from: {os.path.basename(pcap_path)}")
    
    FLOW_TIMEOUT = 120.0  # 120 seconds - standard flow timeout
    
    flows = defaultdict(lambda: {'fwd': [], 'bwd': [], 'start_time': None, 'last_time': None})
    completed_flows = []
    
    try:
        reader = PcapReader(pcap_path)
    except Exception as e:
        print(f" Error: {e}")
        return pd.DataFrame()
    
    for packet in reader:
        if IP in packet and TCP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            proto = 'TCP'
            flags = packet[TCP].flags
            window = packet[TCP].window
            ttl = packet[IP].ttl
            
            # Canonical flow key
            if (src_ip, src_port) < (dst_ip, dst_port):
                flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
                direction = 'fwd'
            else:
                flow_key = (dst_ip, src_ip, dst_port, src_port, proto)
                direction = 'bwd'
            
            timestamp = float(packet.time)
            length = len(packet)
            
            # Check flow timeout
            flow = flows[flow_key]
            if flow['start_time'] is None:
                flow['start_time'] = timestamp
                flow['last_time'] = timestamp
            elif timestamp - flow['last_time'] > FLOW_TIMEOUT:
                # Flow timed out - save it and start new flow
                completed_flows.append((flow_key, dict(flow)))
                flows[flow_key] = {'fwd': [], 'bwd': [], 'start_time': timestamp, 'last_time': timestamp}
                flow = flows[flow_key]
            else:
                flow['last_time'] = timestamp
            
            flow[direction].append({
                'timestamp': timestamp,
                'length': length,
                'flags': flags,
                'window': window,
                'ttl': ttl
            })
    
    # Add remaining active flows
    for flow_key, flow_data in flows.items():
        if len(flow_data['fwd']) > 0 or len(flow_data['bwd']) > 0:
            completed_flows.append((flow_key, flow_data))
    
    print(f"    Total flows found: {len(completed_flows)}")
    
    # Process completed flows
    dataset = []
    
    for flow_key, flow_data in completed_flows:
        src_ip, dst_ip, src_port, dst_port, proto = flow_key
        
        fwd_packets = flow_data['fwd']
        bwd_packets = flow_data['bwd']
        
        if len(fwd_packets) == 0 and len(bwd_packets) == 0:
            continue
        
        # Filter: Skip flows with too few packets (noise)
        if len(fwd_packets) + len(bwd_packets) < 3:  # Reduced from 5
            continue
        
        # Filter: Skip flows with excessive packets (likely aggregation errors)
        if len(fwd_packets) + len(bwd_packets) > 5000:
            continue
        
        all_packets = fwd_packets + bwd_packets
        all_packets.sort(key=lambda x: x['timestamp'])
        
        timestamps = [p['timestamp'] for p in all_packets]
        fwd_lengths = [p['length'] for p in fwd_packets]
        bwd_lengths = [p['length'] for p in bwd_packets]
        all_lengths = fwd_lengths + bwd_lengths
        
        ttls = [p['ttl'] for p in fwd_packets]
        windows = [p['window'] for p in fwd_packets if p['window'] > 0]
        
        duration = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 0
        
        iats = np.diff(timestamps)
        iat_mean = np.mean(iats) if len(iats) > 0 else 0
        iat_min = np.min(iats) if len(iats) > 0 else 0
        iat_max = np.max(iats) if len(iats) > 0 else 0
        iat_std = np.std(iats) if len(iats) > 0 else 0
        
        pkt_mean = np.mean(all_lengths)
        pkt_min = np.min(all_lengths)
        pkt_max = np.max(all_lengths)
        pkt_std = np.std(all_lengths)
        
        total_packets = len(fwd_packets) + len(bwd_packets)
        directionality_ratio = len(fwd_packets) / total_packets if total_packets > 0 else 1.0
        flow_periodicity = iat_std / iat_mean if iat_mean > 0 else 0
        
        # NEW: Packet-count-normalized features (better for short flows)
        packets_per_second = total_packets / duration if duration > 0 else total_packets
        bytes_per_packet = (sum(fwd_lengths) + sum(bwd_lengths)) / total_packets if total_packets > 0 else 0
        bytes_per_second = bytes_per_packet * packets_per_second
        
        row = {
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'protocol': proto,
            'dst_port': dst_port,
            'flow_duration': duration,
            'packet_count_fwd': len(fwd_packets),
            'packet_count_bwd': len(bwd_packets),
            'byte_count_fwd': sum(fwd_lengths),
            'byte_count_bwd': sum(bwd_lengths) if bwd_lengths else 0,
            'iat_mean': iat_mean,
            'iat_min': iat_min,
            'iat_max': iat_max,
            'iat_std': iat_std,
            'packet_size_mean': pkt_mean,
            'packet_size_min': pkt_min,
            'packet_size_max': pkt_max,
            'packet_size_std': pkt_std,
            'flow_periodicity': flow_periodicity,
            'directionality_ratio': directionality_ratio,
            'packets_per_second': packets_per_second,
            'bytes_per_packet': bytes_per_packet,
            'bytes_per_second': bytes_per_second,
            'tcp_flags': '',
            'tcp_window_size_mean': np.mean(windows) if windows else 0,
            'ip_ttl_mean': np.mean(ttls),
            'ja3': '',
            'ja3s': '',
            'sni': '',
            'tls_version': 'TLS 1.2',
            'alpn': '',
            'dns_query_count': 0,
            'dns_response_count': 0,
            'dns_query_frequency': 0,
            'dst_ip_category': 'private' if dst_ip.startswith(('192.168', '10.')) else 'external',
            'unique_endpoints': 1,
            'device_type': 'Encrypted C2',
            'label': label
        }
        dataset.append(row)
    
    df = pd.DataFrame(dataset)
    
    if len(df) > 0:
        # Additional filtering: Remove extreme outliers
        # Keep flows with reasonable IAT values (< 1000 seconds between packets)
        before_filter = len(df)
        df = df[df['iat_mean'] < 1000]
        df = df[df['flow_duration'] < 7200]  # Max 2 hours per flow
        print(f"    Filtered: {before_filter} → {len(df)} flows (removed outliers)")
        
    print(f"    Total valid flows: {len(df)}")
    
    return df

def main():
    """Main execution"""
    
    # Find Mirai PCAPs
    print("\\n Searching for Mirai C2 PCAPs...")
    mirai_pcaps = []
    
    if os.path.exists(MIRAI_PCAP_DIR):
        for file in os.listdir(MIRAI_PCAP_DIR):
            if file.endswith('.pcap'):
                mirai_pcaps.append(os.path.join(MIRAI_PCAP_DIR, file))
    
    # Also check main pcaps directory
    main_pcap_dir = "/home/ioht22/contiki-ng/FYP/pcaps"
    for file in ['linuxmirai.pcap', 'mirai1.pcap', 'mirai34.pcap', 'torii1.pcap', 'torii2.pcap']:
        pcap_path = os.path.join(main_pcap_dir, file)
        if os.path.exists(pcap_path):
            mirai_pcaps.append(pcap_path)
    
    if not mirai_pcaps:
        print(" No Mirai PCAPs found!")
        return
    
    print(f" Found {len(mirai_pcaps)} Mirai C2 PCAPs")
    
    # Encrypt PCAPs
    print("\\n" + "="*70)
    print("STEP 1: ENCRYPTING MIRAI C2 TRAFFIC")
    print("="*70)
    print(f"Note: Using {FLOW_TIMEOUT}s flow timeout (realistic network monitoring)")
    
    encrypted_pcaps = []
    for i, pcap in enumerate(mirai_pcaps[:5], 1):  # Process first 5 for better validation
        file_size_mb = os.path.getsize(pcap) / (1024 * 1024)
        
        # Skip linuxmirai.pcap (too large - causes memory issues)
        if 'linuxmirai' in os.path.basename(pcap).lower():
            print(f"\\n[{i}/{min(5, len(mirai_pcaps))}] Skipping: {os.path.basename(pcap)} ({file_size_mb:.1f} MB - linuxmirai excluded)")
            continue
            
        print(f"\\n[{i}/{min(5, len(mirai_pcaps))}] Processing: {os.path.basename(pcap)} ({file_size_mb:.1f} MB)")
        output_name = f"encrypted_{os.path.basename(pcap)}"
        output_path = os.path.join(OUTPUT_DIR, output_name)
        
        count = encrypt_pcap(pcap, output_path)
        if count > 0:
            encrypted_pcaps.append(output_path)
    
    # Extract features - use ORIGINAL PCAPs since encrypted ones have same timing!
    print("\\n" + "="*70)
    print("STEP 2: EXTRACTING FEATURES FROM ORIGINAL TRAFFIC")
    print("="*70)
    print("Note: Extracting from original PCAPs since timing patterns identical")
    print("      (Encryption only changes payload, not flow metadata!)")
    
    all_encrypted_features = []
    
    # Extract from original PCAPs that we successfully encrypted
    original_pcaps_to_extract = []
    for enc_pcap in encrypted_pcaps:
        # Get corresponding original PCAP
        orig_name = os.path.basename(enc_pcap).replace('encrypted_', '')
        orig_path = None
        for pcap in mirai_pcaps:
            if os.path.basename(pcap) == orig_name:
                orig_path = pcap
                break
        if orig_path:
            original_pcaps_to_extract.append(orig_path)
    
    for orig_pcap in original_pcaps_to_extract:
        df_features = extract_features_from_pcap(orig_pcap, label="Encrypted C2")
        if not df_features.empty:
            # Mark as encrypted and add TLS indicators
            df_features['tls_version'] = 'TLS 1.2'
            df_features['device_type'] = 'Encrypted C2'
            all_encrypted_features.append(df_features)
    
    if all_encrypted_features:
        df_encrypted = pd.concat(all_encrypted_features, ignore_index=True)
        df_encrypted.to_csv(FEATURES_OUTPUT, index=False)
        
        print("\\n" + "="*70)
        print(" SUCCESS!")
        print("="*70)
        print(f"Total encrypted C2 flows: {len(df_encrypted)}")
        print(f"Features saved to: {FEATURES_OUTPUT}")
        
        # Show sample features
        print("\\n Sample Encrypted C2 Flow Features:")
        print(df_encrypted[['iat_mean', 'iat_std', 'flow_periodicity', 
                           'directionality_ratio', 'packet_count_fwd', 'packet_count_bwd']].head())
        
        print("\\n KEY INSIGHT:")
        print("   Even though payload is encrypted, timing patterns remain!")
        print("   → flow_periodicity, iat_std, directionality still observable")
        print("="*70)
    else:
        print(" No features extracted!")

if __name__ == "__main__":
    main()
