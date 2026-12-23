import os, re, subprocess
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["https://devyasin.online"],
                   allow_methods=["POST"], allow_headers=["*"])


class Req(BaseModel):
    command: str


@app.api_route("/", methods=["GET", "HEAD"])
def status():
    return {"status": "ok"}


@app.post("/deploy")
def deploy(req: Req):
    tid = re.search(r"--token-id[\s=]+(ak-\w+)", req.command)
    sec = re.search(r"--token-secret[\s=]+(as-\w+)", req.command)
    if not tid or not sec:
        raise HTTPException(400, "Token ঠিক নেই")
    env = {**os.environ, "MODAL_TOKEN_ID": tid[1], "MODAL_TOKEN_SECRET": sec[1],
           "PYTHONIOENCODING": "utf-8", "COLUMNS": "200"}
    try:
        r = subprocess.run(["modal", "deploy", "template_app.py"], env=env,
                           capture_output=True, text=True, timeout=280)
    except subprocess.TimeoutExpired:
        raise HTTPException(504, "Deploy হতে বেশি সময় লাগছে")
    if r.returncode != 0:
        err = (r.stderr + "\n" + r.stdout).replace(sec[1], "***").replace(tid[1], "***")
        print(err, flush=True)
        raise HTTPException(500, "Deploy হয়নি: " + err.strip()[-1500:])
    url = re.search(r"https://[\w.-]+\.modal\.run", r.stdout)
    return {"url": url[0] if url else None}


@app.get("/site", response_class=HTMLResponse)
def site():
    return '<meta charset="utf-8"><h1>আমার সাইট চালু হয়েছে!</h1>'
