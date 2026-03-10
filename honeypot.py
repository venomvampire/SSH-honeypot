import socket
import logging
import sqlite3
import datetime

# 1. Setup Structured Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

# 2. Setup SQL Database for Logs
def setup_database():
    """Initializes a lightweight SQLite database to store attacker data."""
    conn = sqlite3.connect('honeypot_logs.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS connections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT,
            port INTEGER,
            client_banner TEXT,
            timestamp TEXT
        )
    ''')
    conn.commit()
    return conn

def start_raw_socket_honeypot(host='0.0.0.0', port=2222):
    """
    Starts the raw socket listener. 
    Note: We use port 2222 because GitHub Codespaces likely restricts port 22.
    """
    db_conn = setup_database()
    
    # Create a raw TCP socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
    # Allow the port to be reused immediately after stopping the script
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server_socket.bind((host, port))
        server_socket.listen(5)
        logging.info(f"Raw Socket Honeypot active and listening on {host}:{port}...")

        while True:
            # Accept the incoming connection
            client_socket, client_address = server_socket.accept()
            ip, port_num = client_address
            timestamp = datetime.datetime.now().isoformat()
            
            logging.info(f"Alert: Connection attempt detected from {ip}:{port_num}")

            try:
                # 3. Simulate a Real SSH Server
                # Send a standard OpenSSH banner to trick the attacker's scanner
                fake_server_banner = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1\r\n"
                client_socket.send(fake_server_banner)
                
                # Receive the attacker's client banner (identifies their tools)
                client_data = client_socket.recv(1024).decode('utf-8', errors='ignore').strip()
                logging.info(f"Captured Attacker Banner: {client_data}")

                # 4. Log the trapped data to the SQL Database
                cursor = db_conn.cursor()
                cursor.execute(
                    "INSERT INTO connections (ip_address, port, client_banner, timestamp) VALUES (?, ?, ?, ?)",
                    (ip, port_num, client_data, timestamp)
                )
                db_conn.commit()
                logging.info("Data successfully written to SQL database.")

            except Exception as e:
                logging.error(f"Error handling connection from {ip}: {e}")
            finally:
                # Drop the connection before they attempt to start the complex crypto handshake
                client_socket.close()

    except KeyboardInterrupt:
        logging.info("\nShutting down honeypot securely...")
    finally:
        server_socket.close()
        db_conn.close()

if __name__ == "__main__":
    start_raw_socket_honeypot()
