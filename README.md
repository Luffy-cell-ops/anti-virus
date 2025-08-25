Guardian Health Security Suite

Run locally:

1. Create venv (optional) and install requirements:
   - pip install -r requirements.txt
2. Start server:
   - uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
3. Open http://localhost:8000

Features implemented:
- AES-GCM file encryption/decryption
- PII data leak checker (emails/phones/SSN/IP/credit cards)
- Realtime filesystem monitor
- Cleanup: temp/cache remover and disk usage
- Encrypted password vault
- Process list and terminate
- Hospital-themed UI with carousel

Note: Many requested modules are scaffolded as placeholders under /features/{name} for future development.