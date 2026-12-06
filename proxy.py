import socket
import threading
import sys

def relay(src, dst, name):
    """Bidirectional byte relay."""
    try:
        while True:
            data = src.recv(8192)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass

def handle(client_sock, addr):
    try:
        # Read CONNECT request line-by-line until \r\n\r\n
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = client_sock.recv(4096)
            if not chunk:
                client_sock.close()
                return
            buf += chunk

        first_line = buf.split(b"\r\n")[0].decode()
        if not first_line.startswith("CONNECT"):
            client_sock.close()
            return

        host, port = first_line.split()[1].rsplit(":", 1)
        port = int(port)
        print(f"[+] CONNECT {host}:{port} from {addr}")

        # Connect to target
        remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        remote.settimeout(30)
        remote.connect((host, port))

        # Acknowledge tunnel
        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

        # Bidirectional relay
        t1 = threading.Thread(target=relay, args=(client_sock, remote, "c2r"))
        t2 = threading.Thread(target=relay, args=(remote, client_sock, "r2c"))
        t1.daemon = True
        t2.daemon = True
        t1.start()
        t2.start()
        t1.join(timeout=300)
        t2.join(timeout=300)

        print(f"[-] Tunnel closed: {host}:{port}")
    except Exception as e:
        print(f"[!] Error: {e}")
    finally:
        try:
            client_sock.close()
        except Exception:
            pass

def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 8888))
    server.listen(20)
    print(f"Proxy listening on 127.0.0.1:8888 (Ctrl+C to stop)")
    
    while True:
        client, addr = server.accept()
        threading.Thread(target=handle, args=(client, addr)).start()

if __name__ == "__main__":
    main()