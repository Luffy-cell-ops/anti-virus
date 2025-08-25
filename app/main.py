from fastapi import FastAPI, Request, UploadFile, File, Form, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates
from starlette.background import BackgroundTasks
from pathlib import Path
import io
import os
from typing import Optional

from .security.encryption import encrypt_bytes, decrypt_bytes
from .security.pii_scan import scan_text_for_pii
from .security.realtime_monitor import security_monitor
from .security.cleanup import summarize_disk_usage, clean_temp_and_cache
from .security.password_vault import PasswordVault
from .security.process_utils import list_processes, terminate_process


BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = BASE_DIR / "app" / "templates"
STATIC_DIR = BASE_DIR / "app" / "static"
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

app = FastAPI(title="Guardian Health Security Suite", description="Hospital-themed security dashboard")

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


# Encryption/Decryption
@app.get("/encrypt", response_class=HTMLResponse)
async def encrypt_page(request: Request):
    return templates.TemplateResponse("encrypt.html", {"request": request})


@app.post("/encrypt")
async def encrypt_action(password: str = Form(...), file: UploadFile = File(...)):
    content = await file.read()
    encrypted = encrypt_bytes(password=password, plaintext=content)
    filename = f"{file.filename}.enc"
    return StreamingResponse(io.BytesIO(encrypted), media_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename={filename}"})


@app.post("/decrypt")
async def decrypt_action(password: str = Form(...), file: UploadFile = File(...)):
    content = await file.read()
    try:
        decrypted = decrypt_bytes(password=password, ciphertext=content)
    except Exception:
        raise HTTPException(status_code=400, detail="Failed to decrypt. Wrong password or corrupted file.")
    filename = file.filename.replace(".enc", "") or "decrypted.bin"
    return StreamingResponse(io.BytesIO(decrypted), media_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename={filename}"})


# PII scan
@app.get("/pii", response_class=HTMLResponse)
async def pii_page(request: Request):
    return templates.TemplateResponse("pii.html", {"request": request})


@app.post("/pii")
async def pii_action(text: str = Form(None), file: UploadFile = File(None)):
    if file is not None:
        content = (await file.read()).decode("utf-8", errors="ignore")
    else:
        content = text or ""
    findings = scan_text_for_pii(content)
    return JSONResponse({"findings": findings})


# Realtime monitor
@app.get("/monitor", response_class=HTMLResponse)
async def monitor_page(request: Request):
    return templates.TemplateResponse("monitor.html", {"request": request, "is_running": security_monitor.is_running})


@app.post("/monitor/start")
async def monitor_start(path: str = Form(default=str(Path.home()))):
    if security_monitor.is_running:
        return JSONResponse({"status": "already_running"})
    security_monitor.start(path)
    return JSONResponse({"status": "started", "path": path})


@app.post("/monitor/stop")
async def monitor_stop():
    if not security_monitor.is_running:
        return JSONResponse({"status": "not_running"})
    security_monitor.stop()
    return JSONResponse({"status": "stopped"})


@app.get("/monitor/events")
async def monitor_events(limit: int = 100):
    return JSONResponse({"events": security_monitor.get_events(limit=limit)})


# Cleanup
@app.get("/cleanup", response_class=HTMLResponse)
async def cleanup_page(request: Request):
    usage = summarize_disk_usage()
    return templates.TemplateResponse("cleanup.html", {"request": request, "usage": usage})


@app.post("/cleanup/run")
async def cleanup_run():
    result = clean_temp_and_cache()
    return JSONResponse(result)


# Password Vault (simple local encrypted store)
VAULT_PATH = DATA_DIR / "vault.enc"


@app.get("/vault", response_class=HTMLResponse)
async def vault_page(request: Request):
    return templates.TemplateResponse("vault.html", {"request": request, "vault_exists": VAULT_PATH.exists()})


@app.post("/vault/create")
async def vault_create(master_password: str = Form(...)):
    vault = PasswordVault(path=str(VAULT_PATH))
    vault.create(master_password)
    return RedirectResponse(url="/vault", status_code=303)


@app.post("/vault/add")
async def vault_add(master_password: str = Form(...), name: str = Form(...), username: str = Form(""), password: str = Form("")):
    vault = PasswordVault(path=str(VAULT_PATH))
    vault.load(master_password)
    vault.add_entry(name=name, username=username, password=password)
    vault.save()
    return RedirectResponse(url="/vault", status_code=303)


@app.post("/vault/delete")
async def vault_delete(master_password: str = Form(...), name: str = Form(...)):
    vault = PasswordVault(path=str(VAULT_PATH))
    vault.load(master_password)
    vault.delete_entry(name)
    vault.save()
    return RedirectResponse(url="/vault", status_code=303)


@app.post("/vault/list")
async def vault_list(master_password: str = Form(...)):
    vault = PasswordVault(path=str(VAULT_PATH))
    vault.load(master_password)
    return JSONResponse({"entries": vault.list_entries()})


# Processes
@app.get("/processes", response_class=HTMLResponse)
async def processes_page(request: Request):
    processes = list_processes()
    return templates.TemplateResponse("processes.html", {"request": request, "processes": processes})


@app.post("/processes/terminate")
async def processes_terminate(pid: int = Form(...)):
    success, error = terminate_process(pid)
    if not success:
        raise HTTPException(status_code=400, detail=error)
    return RedirectResponse(url="/processes", status_code=303)


# Placeholder routes (stubs) for other features
PLACEHOLDERS = [
    "vpn", "kids", "endpoint", "dns", "adblock", "mic", "camera", "trust", "webfilter",
    "broad", "firewall", "browser", "hijack", "malware", "application", "network", "deepscan",
    "ransomware", "antivirus", "safeweb", "removal", "phishing", "firewall2", "cleanup2", "appmgmt",
    "dnd", "stalkware", "drivehealth", "pwcheck", "idwallet", "removeaccess", "smarthome", "ai",
    "pchc", "aiassistant", "blockhack", "ipenc", "takeover", "speedboost", "corruptedfix", "genie",
    "hacking", "deepfake", "darkweb", "privacy", "lifelock", "stollenwallet", "credits", "alerts",
    "fixrepair", "securefiles", "antispy", "cryptomining", "emailprotect", "systemadblock", "breach",
    "updater", "driverfix", "premium"
]


@app.get("/features/{name}", response_class=HTMLResponse)
async def feature_placeholder(request: Request, name: str):
    if name not in PLACEHOLDERS:
        raise HTTPException(status_code=404)
    return templates.TemplateResponse("placeholder.html", {"request": request, "name": name})


