import sqlite3
from datetime import datetime

# Name of our database file
# This will be created automatically in your BOT folder
DATABASE_FILE = "botnet_detection.db"


def create_connection():
    """
    Create a connection to the SQLite database.
    If the database file doesn't exist, it creates one automatically.
    """
    conn = sqlite3.connect(DATABASE_FILE)
    return conn


def create_tables():
    """
    Create the packets and alerts tables
    if they don't already exist.
    """
    conn = create_connection()
    cursor = conn.cursor()

    # Create packets table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS packets (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            time        TEXT NOT NULL,
            src_ip      TEXT NOT NULL,
            dst_ip      TEXT NOT NULL,
            protocol    TEXT NOT NULL,
            size        INTEGER NOT NULL
        )
    ''')

    # Create alerts table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            time        TEXT NOT NULL,
            alert_type  TEXT NOT NULL,
            src_ip      TEXT NOT NULL,
            details     TEXT NOT NULL
        )
    ''')

    conn.commit()
    conn.close()
    print("[DB] Tables created successfully.")


def log_packet(packet_info):
    """
    Save a captured packet to the packets table.
    Called for every packet we capture.
    """
    conn = create_connection()
    cursor = conn.cursor()

    cursor.execute('''
        INSERT INTO packets (time, src_ip, dst_ip, protocol, size)
        VALUES (?, ?, ?, ?, ?)
    ''', (
        packet_info["time"],
        packet_info["src_ip"],
        packet_info["dst_ip"],
        packet_info["protocol"],
        packet_info["size"]
    ))

    conn.commit()
    conn.close()


def log_alert(alert_info):
    """
    Save a detected alert to the alerts table.
    Called whenever our detection logic fires.
    """
    conn = create_connection()
    cursor = conn.cursor()

    cursor.execute('''
        INSERT INTO alerts (time, alert_type, src_ip, details)
        VALUES (?, ?, ?, ?)
    ''', (
        alert_info["time"],
        alert_info["type"],
        alert_info["src_ip"],
        alert_info["details"]
    ))

    conn.commit()
    conn.close()
    print(f"[DB] Alert saved: {alert_info['type']} from {alert_info['src_ip']}")


def get_all_packets():
    """
    Retrieve all packets from the database.
    """
    conn = create_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM packets ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return rows


def get_all_alerts():
    """
    Retrieve all alerts from the database.
    """
    conn = create_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM alerts ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return rows


def get_summary():
    """
    Return a quick summary of what's in the database.
    """
    conn = create_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM packets")
    total_packets = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM alerts")
    total_alerts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(DISTINCT src_ip) FROM packets")
    unique_ips = cursor.fetchone()[0]

    conn.close()

    return {
        "total_packets" : total_packets,
        "total_alerts"  : total_alerts,
        "unique_ips"    : unique_ips
    }


# Create tables when this file is first run
if __name__ == "__main__":
    create_tables()
    print("[DB] Database initialized successfully!")
    print(f"[DB] Database file: {DATABASE_FILE}")