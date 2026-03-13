import threading
import queue
import sqlite3
import datetime
import logging
from scapy.all import sniff, TCP, IP

# Configuration
DB_NAME = "intrusions.db"
QUEUE_TIMEOUT = 1
MAX_QUEUE_SIZE = 10000

# Setup Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class DatabaseManager:
    def __init__(self, db_name):
        self.db_name = db_name
        self.conn = None
        self.cursor = None

    def connect(self):
        # check_same_thread=False allows sharing connection between threads
        self.conn = sqlite3.connect(self.db_name, check_same_thread=False)
        self.cursor = self.conn.cursor()
        self.init_db()

    def init_db(self):
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS Intrusions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                ip_origen TEXT,
                puerto_destino INTEGER,
                tipo_ataque TEXT,
                riesgo TEXT
            )
        ''')
        self.conn.commit()

    def insert_intrusion(self, ip_origen, puerto_destino, tipo_ataque, riesgo):
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.cursor.execute('''
            INSERT INTO Intrusions (timestamp, ip_origen, puerto_destino, tipo_ataque, riesgo)
            VALUES (?, ?, ?, ?, ?)
        ''', (timestamp, ip_origen, puerto_destino, tipo_ataque, riesgo))
        self.conn.commit()

    def close(self):
        if self.conn:
            self.conn.close()

def fingerprint_os(ttl, window_size):
    """
    Basic OS fingerprinting based on initial TTL and Window size.
    Typical values:
    Linux/Unix: TTL ~64
    Windows: TTL ~128
    Cisco/Network devices: TTL ~255
    """
    if ttl <= 64:
        return "Linux/Unix"
    elif ttl <= 128:
        return "Windows"
    elif ttl <= 255:
        return "Cisco/Network"
    return "Unknown"

def packet_analyzer(packet_queue, db_manager):
    """
    Consumer thread: Processes packets from the queue and detects attacks safely without losing packets.
    """
    logging.info("Analyzer thread started.")
    while True:
        try:
            # Block until a packet is available or timeout occurs
            packet = packet_queue.get(timeout=QUEUE_TIMEOUT)
            
            if packet is None: # Poison pill to gracefully exit
                break

            if packet.haslayer(IP) and packet.haslayer(TCP):
                ip_layer = packet[IP]
                tcp_layer = packet[TCP]

                ip_src = ip_layer.src
                dst_port = tcp_layer.dport
                flags = tcp_layer.flags
                ttl = ip_layer.ttl
                window = tcp_layer.window

                # Detect SYN Scan (only SYN flag set)
                if flags == 'S':  
                    os_guess = fingerprint_os(ttl, window)
                    logging.warning(f"[!] SYN Scan detected from {ip_src} (OS: {os_guess}) to port {dst_port}")
                    db_manager.insert_intrusion(ip_src, dst_port, f"SYN Scan ({os_guess})", "High")

                # Detect XMAS Scan (FIN, PSH, URG flags set)
                elif flags == 'FPU': 
                    os_guess = fingerprint_os(ttl, window)
                    logging.warning(f"[!] XMAS Scan detected from {ip_src} (OS: {os_guess}) to port {dst_port}")
                    db_manager.insert_intrusion(ip_src, dst_port, f"XMAS Scan ({os_guess})", "Critical")

            packet_queue.task_done()
        except queue.Empty:
            continue
        except sqlite3.Error as e:
            logging.error(f"Database error: {e}")
        except Exception as e:
            logging.error(f"Error processing packet: {e}")

    logging.info("Analyzer thread stopping.")

def start_sniffer(packet_queue, interface=None):
    """
    Producer: Captures packets via Scapy and puts them in the Multithreading Queue.
    """
    logging.info(f"Starting packet sniffer on interface: {interface if interface else 'Default'}")
    
    def enqueue_packet(packet):
        try:
            # Non-blocking put to quickly return to sniffing
            packet_queue.put(packet, block=False)
        except queue.Full:
            logging.error("Packet queue is full! High traffic causing packet drops.")

    try:
        # filter="tcp" delegates BPF filtering to OS level, highly optimizing performance
        sniff(filter="tcp", prn=enqueue_packet, store=False, iface=interface)
    except OSError as e:
        logging.error(f"OS Error (Do you have Admin/Root privileges?): {e}")
    except Exception as e:
        logging.error(f"Failed to start sniffer: {e}")

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Network Auditor: Detects SYN and XMAS scans using Scapy in Real-Time.")
    parser.add_argument("-i", "--interface", help="Network interface to sniff on (e.g., eth0, wlan0)", default=None)
    args = parser.parse_args()

    # Initialize Thread-Safe Queue and SQLite Database
    packet_queue = queue.Queue(maxsize=MAX_QUEUE_SIZE)
    db = DatabaseManager(DB_NAME)
    db.connect()
    logging.info("Database initialized.")

    # Start Analyzer Thread (Consumer)
    analyzer_thread = threading.Thread(target=packet_analyzer, args=(packet_queue, db), daemon=True)
    analyzer_thread.start()

    try:
        # Start Sniffer (Producer - Blocking main thread)
        start_sniffer(packet_queue, args.interface)
    except KeyboardInterrupt:
        logging.info("Keyboard interrupt received. Stopping sniffing...")
    finally:
        # Graceful shutdown processing remaining packets
        packet_queue.put(None) 
        analyzer_thread.join(timeout=5)
        db.close()
        logging.info("Network Auditor stopped cleanly.")
