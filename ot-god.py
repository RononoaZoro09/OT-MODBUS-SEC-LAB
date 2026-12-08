#!/usr/bin/env python3
"""Epic redirect server: ot-god.local -> GitHub OT Modbus Lab"""
from http.server import HTTPServer, BaseHTTPRequestHandler

TARGET = "https://github.com/RononoaZoro09/OT-MODBUS-SEC-LAB/tree/advanced-security"


class RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", TARGET)
        self.end_headers()

    def log_message(self, format, *args):
        pass  # Keep it quiet


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 80), RedirectHandler)
    print("OT-GOD listening on port 80 ->", TARGET)
    server.serve_forever()
