
import socket
import threading
import time

TARGET = "127.0.0.1"
HOLD_SECONDS = 6

def start_server(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server.bind((TARGET, port))
        server.listen(1)
        server.settimeout(10)

        try:
            connection, address = server.accept()
            print(f"[+] Server accepted connection on port {port}")
            time.sleep(HOLD_SECONDS)
            connection.close()
        except socket.timeout:
            pass

    except OSError as error:
        print(f"[-] Server error on port {port}: {error}")

    finally:
        server.close()


ports = range(5001, 5011)
threads = []

# Start 10 temporary localhost servers.
for port in ports:
    thread = threading.Thread(target=start_server, args=(port,))
    thread.start()
    threads.append(thread)

time.sleep(1)

clients = []

# Connect to all 10 ports and keep connections open.
for port in ports:
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.settimeout(2)

    try:
        client.connect((TARGET, port))
        clients.append(client)
        print(f"[+] Connected to localhost:{port}")
    except OSError as error:
        print(f"[-] Could not connect to port {port}: {error}")
        client.close()

print("\n[+] Holding connections open for monitoring...")
time.sleep(HOLD_SECONDS)

# Close client connections.
for client in clients:
    client.close()

for thread in threads:
    thread.join()

print("\n[+] Localhost port simulation completed")
