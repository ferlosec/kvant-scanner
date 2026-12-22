"""Lab mail server: SMTP that offers STARTTLS, then a TLS handshake, nothing else.

It exists so the lab has a STARTTLS endpoint with known cryptography. The TLS
side is the Python ssl module over the image's OpenSSL, with its default groups.
It accepts no mail. Usage: starttls.py PORT CERT KEY [BIND]
BIND defaults to 127.0.0.1; the lab container passes its own wildcard address.
"""

import socket
import ssl
import sys
import threading


def serve(conn: socket.socket, ctx: ssl.SSLContext) -> None:
    try:
        conn.settimeout(10)
        conn.sendall(b"220 lab.kvant.test ESMTP\r\n")
        f = conn.makefile("rb")
        while True:
            line = f.readline()
            if not line:
                return
            verb = line.strip().upper()
            if verb.startswith((b"EHLO", b"HELO")):
                conn.sendall(b"250-lab.kvant.test\r\n250 STARTTLS\r\n")
            elif verb == b"STARTTLS":
                conn.sendall(b"220 Ready to start TLS\r\n")
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(10)
                    while tls.recv(4096):
                        tls.sendall(b"554 lab server, no mail accepted\r\n")
                return
            elif verb == b"QUIT":
                conn.sendall(b"221 Bye\r\n")
                return
            else:
                conn.sendall(b"502 Not implemented\r\n")
    except (OSError, ssl.SSLError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    port, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    bind = sys.argv[4] if len(sys.argv) > 4 else "127.0.0.1"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    with socket.create_server((bind, port)) as srv:
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=serve, args=(conn, ctx), daemon=True).start()


if __name__ == "__main__":
    main()
