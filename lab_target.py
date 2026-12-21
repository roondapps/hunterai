from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

class VulnerableLab(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
        
        query = parse_qs(urlparse(self.path).query)
        q = query.get("q", [""])[0]
        
        # Ini adalah celah XSS (input user langsung dimasukkan ke HTML tanpa sanitasi)
        html = f"<html><body><h1>Pencarian: {q}</h1></body></html>"
        self.wfile.write(html.encode())

print("Lab XSS berjalan di port 8080...")
HTTPServer(('127.0.0.1', 8080), VulnerableLab).serve_forever()
