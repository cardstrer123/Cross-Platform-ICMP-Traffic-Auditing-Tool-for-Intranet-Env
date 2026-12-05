import socket
import struct
import os
import sys
import json
import urllib.request
import threading
import time

# 简单的内存缓存，避免频繁请求同一IP
ip_cache = {}

def get_ip_location(ip_address):
    
    if ip_address in ip_cache:
        return ip_cache[ip_address]
    
    # 跳过本地回环和私有地址查询，节省时间
    if ip_address.startswith("127.") or ip_address.startswith("192.168.") or ip_address.startswith("10."):
        loc_info = {"country": "Local", "city": "LAN", "org": "Private Network"}
        ip_cache[ip_address] = loc_info
        return loc_info

    try:
        url = f"http://ip-api.com/{ip_address}"
        req = urllib.request.Request(url, headers={'User-Agent': 'Python/ICMP-Sniffer'})
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode('utf-8'))
            if data.get('status') == 'fail':
                loc_info = {"country": "Unknown", "city": "Unknown", "org": "Unknown"}
            else:
                loc_info = {
                    "country": data.get('country', 'Unknown'),
                    "city": data.get('city', 'Unknown'),
                    "org": data.get('org', 'Unknown')
                }
            ip_cache[ip_address] = loc_info
            return loc_info
    except Exception as e:
        return {"country": "Error", "city": str(e), "org": "N/A"}

def parse_icmp_packet(raw_data, src_ip, dst_ip):
    """
    解析 ICMP 数据包头部
    """
    if len(raw_data) < 8:
        return None
    
    icmp_type, icmp_code, checksum, packet_id, sequence = struct.unpack("!BBHHH", raw_data[:8])
    
    type_map = {
        0: "Echo Reply",
        3: "Destination Unreachable",
        8: "Echo Request",
        11: "Time Exceeded"
    }
    
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "type": icmp_type,
        "type_str": type_map.get(icmp_type, f"Unknown ({icmp_type})"),
        "code": icmp_code,
        "id": packet_id,
        "seq": sequence
    }

def sniff_linux(interface="eth0"):
    """
    Linux/macOS 下的嗅探逻辑
    """
    print(f"[*] Starting ICMP sniffer on interface {interface}...")
    print("[*] Press Ctrl+C to stop.")
    
    try:
        # AF_PACKET 用于链路层捕获
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        sock.bind((interface, 0))
    except PermissionError:
        print("[!] Error: Root privileges required. Use sudo.")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Socket error: {e}")
        sys.exit(1)

    while True:
        try:
            packet, addr = sock.recvfrom(65535)
            
            # 解析以太网头 (14 bytes)
            eth_protocol = struct.unpack("!H", packet[12:14])[0]
            if eth_protocol != 0x0800: # IPv4
                continue
            
            # 解析 IP 头
            ip_header_len = (packet[14] & 0xF) * 4
            ip_header = packet[14:14+ip_header_len]
            
            # 协议类型在 IP 头的第 10 个字节 (索引 9，相对于 IP 头起始)
            protocol = ip_header[9]
            if protocol != 1: # ICMP
                continue
            
            src_ip = socket.inet_ntoa(ip_header[12:16])
            dst_ip = socket.inet_ntoa(ip_header[16:20])
            
            # 提取 ICMP 数据
            icmp_data = packet[14+ip_header_len:]
            icmp_info = parse_icmp_packet(icmp_data, src_ip, dst_ip)
            
            if icmp_info:
                display_packet_info(icmp_info)
                
        except KeyboardInterrupt:
            print("\n[*] 监听终止 Sniffer stopped.")
            break
        except Exception as e:
            print(f"[!] Packet processing error: {e}")

def sniff_windows():
    """
    Windows 下的嗅探逻辑
    """
    print("[*] Starting ICMP listener on Windows...")
    print("[!] Note: Requires Administrator privileges.")
    
    try:
        host = socket.gethostbyname(socket.gethostname())
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sniffer.bind((host, 0))
        sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
    except PermissionError:
        print("[!] Error: Administrator privileges required.")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Socket error: {e}")
        sys.exit(1)

    print(f"[*]监听开始 Listening on {host}...")
    while True:
        try:
            packet = sniffer.recvfrom(65535)[0]
            
            if len(packet) >= 20:
                ip_header = packet[:20]
                protocol = ip_header[9]
                
                if protocol == 1: # ICMP
                    src_ip = socket.inet_ntoa(ip_header[12:16])
                    dst_ip = socket.inet_ntoa(ip_header[16:20])
                    
                    icmp_data = packet[20:]
                    icmp_info = parse_icmp_packet(icmp_data, src_ip, dst_ip)
                    
                    if icmp_info:
                        display_packet_info(icmp_info)
                        
        except KeyboardInterrupt:
            sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            print("\n[*] Sniffer stopped.")
            break
        except Exception as e:
            pass # Ignore timeout or minor errors

def display_packet_info(icmp_info):
    """
    显示数据包信息并异步查询地理位置
    """
    src_ip = icmp_info['src_ip']
    
    # 在主线程打印基本信息，避免阻塞接收
    print(f"\n[ICMP来电 ICMP Detected]")
    print(f"  Source: {src_ip}")
    print(f"  Destination: {icmp_info['dst_ip']}")
    print(f"  Type: {icmp_info['type_str']} ({icmp_info['type']})")
    
    # 启动线程查询地理位置，避免阻塞主嗅探循环
    thread = threading.Thread(target=query_and_print_location, args=(src_ip,))
    thread.daemon = True
    thread.start()

def query_and_print_location(ip):
    """
    查询并打印地理位置
    """
    loc = get_ip_location(ip)
    print(f"  来源地址: {loc['country']}, {loc['city']}")
    print(f"  组织: {loc['org']}")
    print("-" * 30)

if __name__ == "__main__":
    if os.name == 'nt':
        sniff_windows()
    else:
        iface = "eth0"
        if len(sys.argv) > 1:
            iface = sys.argv[1]
        sniff_linux(iface)
