from http.server import BaseHTTPRequestHandler, HTTPServer
import json

class Handler(BaseHTTPRequestHandler):

    def do_GET(self):
        path = self.path.split("?")[0]

        routes = {
            "/": (200, {"status": "online"}),
            "/health": (200, {"status": "healthy"}),
            "/admin": (401, {"error": "Unauthorized"}),
            "/users": (200, {"users": []}),
            "/profile": (401, {"error": "Unauthorized"}),
            "/account": (401, {"error": "Unauthorized"}),
            "/api/data": (200, {"data": []}),
            "/server-error": (500, {"error": "Internal error"}),
            "/metadata": (200, {"password": None}),
        }

        status, body = routes.get(
            path, (404, {"error": "Not found"})
        )

        self.respond(status, body)

    def do_POST(self):
        self.respond(401, {"error": "Invalid credentials"})

    def respond(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

if __name__ == "__main__":
    print("Local API test lab: http://127.0.0.1:8080", flush=True)
    HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
