"""A stand-in for the token routes of the Mattermost API on 127.0.0.1, for the issuers check of the flake.

Its replies copy those of Mattermost 11.10.1: the create and rotate handlers in server/channels/api4/user.go write the token with no status, so 200, with the fields of model.UserAccessToken.

It writes its port to the file of the first argument, takes the admin token of the second argument as the personal access token of the System Admin admin, and gives the version of the third argument in X-Version-Id.
It keeps no state on disk and knows the bot notes only.
While a file named `lose` is in its folder, it makes, rotates or revokes a token as asked, and closes the connection halfway through the reply, as a reply lost on the way.
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT_FILE, ADMIN, VERSION = sys.argv[1], sys.argv[2], sys.argv[3]
ADMIN_ID = "a" * 26
BOT_ID = "b" * 26
tokens = {}
made = 0


def new_secret():
    global made
    made += 1
    return f"s{made:025d}"


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body, lost=False):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("X-Version-Id", VERSION)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if lost and os.path.exists("lose"):
            data = data[: len(data) // 2]
            self.close_connection = True
        self.wfile.write(data)

    def token(self):
        return self.headers.get("Authorization", "").removeprefix("Bearer ")

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")

    def do_GET(self):
        token = self.token()
        if self.path == "/api/v4/system/ping":
            return self.reply(200, {"status": "OK"})
        if self.path == "/api/v4/users/me":
            if token == ADMIN:
                return self.reply(200, {"id": ADMIN_ID, "username": "admin"})
            if any(entry["token"] == token for entry in tokens.values()):
                return self.reply(200, {"id": BOT_ID, "username": "notes"})
            return self.reply(401, {"id": "api.context.session_expired.app_error"})
        if self.path == "/api/v4/users/username/notes" and token == ADMIN:
            return self.reply(200, {"id": BOT_ID, "username": "notes", "is_bot": True})
        return self.reply(404, {"id": "api.context.404.app_error"})

    def do_POST(self):
        if self.token() != ADMIN:
            return self.reply(401, {"id": "api.context.session_expired.app_error"})
        body = self.body()
        if self.path == f"/api/v4/users/{BOT_ID}/tokens":
            token_id = f"t{len(tokens) + 1:025d}"
            tokens[token_id] = {
                "token": new_secret(),
                "description": body["description"],
                "is_active": True,
                "expires_at": body.get("expires_at", 0),
            }
            return self.reply(200, {"id": token_id, "user_id": BOT_ID, **tokens[token_id]}, lost=True)
        if self.path == "/api/v4/users/tokens/rotate" and body.get("token_id") in tokens:
            entry = tokens[body["token_id"]]
            entry["token"] = new_secret()
            entry["expires_at"] = body.get("expires_at", entry["expires_at"])
            return self.reply(200, {"id": body["token_id"], "user_id": BOT_ID, **entry}, lost=True)
        if self.path == "/api/v4/users/tokens/revoke" and body.get("token_id") in tokens:
            del tokens[body["token_id"]]
            return self.reply(200, {"status": "OK"}, lost=True)
        return self.reply(400, {"id": "api.context.invalid_param.app_error"})

    def log_message(self, format, *args):
        sys.stderr.write(f"{self.command} {self.path}\n")


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(PORT_FILE, "w") as file:
    file.write(str(server.server_address[1]))
server.serve_forever()
