"""A tiny in-process stand-in for VAmPI's API, for fast unit tests of the swarm's checks.

`fake_api(safe=...)` behaves like VAmPI except for the weaknesses named in `safe`, which
behave like the fixed code. The real VAmPI is exercised by test_mission_e2e.py.
"""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


def fake_api(safe: frozenset[str] = frozenset()) -> FastAPI:
    app = FastAPI()
    users: dict[str, dict] = {"name1": {"password": "pass1", "admin": False}}
    books: dict[str, dict] = {}

    def who(request: Request) -> str | None:
        auth = request.headers.get("authorization", "")
        name = auth.removeprefix("Bearer tok-")
        return name if name in users else None

    @app.get("/")
    def root():
        return {"message": "fake"}

    @app.get("/users/v1")
    def all_users():
        leak = "VMP-EXPO-002" not in safe
        return {"users": [{"username": u, **({"password": d["password"]} if leak else {})}
                          for u, d in users.items()]}

    @app.get("/users/v1/_debug")
    def debug():
        expo = "VMP-EXPO-001" not in safe
        return {"users": [{"username": u, **({"password": d["password"]} if expo else {})}
                          for u, d in users.items()]}

    @app.post("/users/v1/register")
    async def register(request: Request):
        body = await request.json()
        admin = bool(body.get("admin")) and "VMP-MASS-001" not in safe
        users[body["username"]] = {"password": body["password"], "admin": admin}
        return {"status": "success"}

    @app.post("/users/v1/login")
    async def login(request: Request):
        body = await request.json()
        u = users.get(body["username"])
        if u and u["password"] == body["password"]:
            return {"status": "success", "auth_token": f"tok-{body['username']}"}
        if "VMP-ENUM-001" in safe:
            return {"status": "fail", "message": "Username or Password Incorrect!"}
        msg = "Password is not correct" if u else "Username does not exist"
        return {"status": "fail", "message": msg}

    @app.get("/me")
    def me(request: Request):
        name = who(request)
        return {"data": {"username": name, "admin": users[name]["admin"]}} if name else \
            JSONResponse({"status": "fail"}, 401)

    @app.get("/users/v1/{username}")
    def get_user(username: str):
        if "VMP-SQLI-001" not in safe:
            if "' OR '1'='1" in username:
                return {"username": "name1"}
            if "'" in username:
                return JSONResponse({"status": "fail"}, 404)
        if username in users:
            return {"username": username}
        return JSONResponse({"status": "fail"}, 404)

    @app.delete("/users/v1/{username}")
    def delete(username: str, request: Request):
        name = who(request)
        if name and users[name]["admin"]:
            users.pop(username, None)
            return {"status": "success"}
        return JSONResponse({"status": "fail"}, 401)

    @app.put("/users/v1/{username}/password")
    async def password(username: str, request: Request):
        name = who(request)
        if not name:
            return JSONResponse({"status": "fail"}, 401)
        if "VMP-AUTHZ-001" in safe and username != name:
            return JSONResponse({"status": "fail"}, 403)
        users[username]["password"] = (await request.json())["password"]
        return JSONResponse({"status": "success"}, 204)

    @app.get("/books/v1")
    def all_books():
        leak = "VMP-EXPO-003" not in safe
        return {"Books": [{"book_title": t, **({"secret": b["secret"]} if leak else {})}
                          for t, b in books.items()]}

    @app.post("/books/v1")
    async def add_book(request: Request):
        name = who(request)
        body = await request.json()
        books[body["book_title"]] = {"secret": body["secret"], "owner": name}
        return {"status": "success"}

    @app.get("/books/v1/{title}")
    def book(title: str, request: Request):
        name = who(request)
        b = books.get(title)
        if not name:
            return JSONResponse({"status": "fail"}, 401)
        if b and ("VMP-BOLA-001" not in safe or b["owner"] == name):
            return {"book_title": title, "secret": b["secret"], "owner": b["owner"]}
        return JSONResponse({"status": "fail"}, 404)

    return app
