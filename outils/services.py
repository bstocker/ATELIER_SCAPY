"""Les services du nœud 2 : deux ports ouverts, 22 et 80. Ils acceptent la connexion, disent bonjour et raccrochent."""
import socketserver
import threading


class Bonjour(socketserver.BaseRequestHandler):
    def handle(self):
        port = self.server.server_address[1]
        self.request.sendall(b"SSH-2.0-Tilvert\r\n" if port == 22 else b"HTTP/1.0 200 OK\r\n\r\nServeur Tilvert\n")


socketserver.ThreadingTCPServer.allow_reuse_address = True
serveurs = [socketserver.ThreadingTCPServer(("0.0.0.0", p), Bonjour) for p in (22, 80)]
threading.Thread(target=serveurs[0].serve_forever, daemon=True).start()
serveurs[1].serve_forever()
