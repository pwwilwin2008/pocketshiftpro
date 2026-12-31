"""Educational inbound-only WhatsApp verification demo. Not an auth provider."""
import os, re, time, secrets, hashlib, hmac, json, sqlite3
from pathlib import Path
from contextlib import contextmanager
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse
from pydantic import BaseModel, Field
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent
DIGITS = re.compile(r'[1-9][0-9]{7,14}\Z')
COMMAND = re.compile(r'VERIFY ([a-f0-9]{32})\Z', re.I)

def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()

def phone_digits(value):
    # Strict international format; production should use libphonenumber.
    if not isinstance(value, str): return None
    value = value.removeprefix('+')
    return value if DIGITS.fullmatch(value) else None

@contextmanager
def connect(path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()

def create_app(db_path, business_number, phone_id, app_secret, verify_token):
    if not phone_digits(business_number) or not all((phone_id, app_secret, verify_token)):
        raise ValueError('Set all WhatsApp configuration values')
    with connect(db_path) as db:
        db.executescript('''CREATE TABLE IF NOT EXISTS challenges (
          id TEXT PRIMARY KEY, phone TEXT NOT NULL, code_hash TEXT UNIQUE NOT NULL,
          poll_hash TEXT NOT NULL, ip TEXT NOT NULL, created INTEGER NOT NULL,
          expires INTEGER NOT NULL, verified INTEGER);
          CREATE INDEX IF NOT EXISTS phone_created ON challenges(phone, created);
          CREATE INDEX IF NOT EXISTS ip_created ON challenges(ip, created);
          CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, received INTEGER);''')
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    class Start(BaseModel):
        phone: str = Field(max_length=32)

    @app.get('/', response_class=HTMLResponse)
    def index():
        return (ROOT / 'index.html').read_text()

    @app.post('/api/start')
    def start(data: Start, request: Request):
        phone = phone_digits(data.phone)
        if not phone: raise HTTPException(400, 'Use international digits with country code')
        now = int(time.time())
        ip = request.client.host if request.client else 'unknown'
        cid, code, poll = secrets.token_hex(16), secrets.token_hex(16), secrets.token_urlsafe(32)
        with connect(db_path) as db:
            db.execute('BEGIN IMMEDIATE')
            for col, value, limit in [('phone',phone,5), ('ip',ip,30)]:
                count = db.execute(f'SELECT count(*) FROM challenges WHERE {col}=? AND created>?', (value, now-3600)).fetchone()[0]
                if count >= limit: raise HTTPException(429, 'Try again later')
            db.execute('INSERT INTO challenges VALUES (?,?,?,?,?,?,?,NULL)', (cid,phone,digest(code),digest(poll),ip,now,now+600))
        url = f'https://wa.me/{phone_digits(business_number)}?text={quote("VERIFY "+code)}'
        return JSONResponse({'id':cid,'poll_token':poll,'url':url,'expires_in':600}, headers={'Cache-Control':'no-store'})

    @app.get('/api/status/{cid}')
    def status(cid: str, request: Request):
        auth = request.headers.get('authorization','')
        if not auth.startswith('Bearer '): raise HTTPException(404)
        with connect(db_path) as db:
            row = db.execute('SELECT poll_hash, expires, verified FROM challenges WHERE id=?',(cid,)).fetchone()
        if not row or not hmac.compare_digest(row['poll_hash'],digest(auth[7:])): raise HTTPException(404)
        state = 'verified' if row['verified'] is not None else 'expired' if row['expires'] <= time.time() else 'pending'
        return JSONResponse({'status':state},headers={'Cache-Control':'no-store'})

    @app.get('/webhook/whatsapp')
    def handshake(request: Request):
        q = request.query_params
        if q.get('hub.mode') == 'subscribe' and hmac.compare_digest(q.get('hub.verify_token',''),verify_token) and q.get('hub.challenge') is not None:
            return PlainTextResponse(q['hub.challenge'])
        raise HTTPException(403)

    @app.post('/webhook/whatsapp')
    async def webhook(request: Request):
        raw = await request.body()
        if len(raw) > 1024*1024: raise HTTPException(413)
        expected = 'sha256=' + hmac.new(app_secret.encode(),raw,hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected,request.headers.get('x-hub-signature-256','')): raise HTTPException(403)
        try: payload = json.loads(raw)
        except ValueError: raise HTTPException(400)
        if payload.get('object') != 'whatsapp_business_account': return {'ok':True}
        now = int(time.time())
        with connect(db_path) as db:
            db.execute('BEGIN IMMEDIATE')
            for entry in payload.get('entry',[]):
                for change in entry.get('changes',[]):
                    value = change.get('value',{})
                    if change.get('field') != 'messages' or value.get('metadata',{}).get('phone_number_id') != phone_id: continue
                    for msg in value.get('messages',[]):
                        if msg.get('type') != 'text' or not msg.get('id'): continue
                        inserted = db.execute('INSERT OR IGNORE INTO events VALUES (?,?)',(msg['id'],now)).rowcount
                        if not inserted: continue
                        # Never treat user_id (BSUID) or an untrusted text/contact card as a phone number.
                        sender = phone_digits(msg.get('from'))
                        match = COMMAND.fullmatch(msg.get('text',{}).get('body','').strip())
                        if not sender or not match: continue
                        db.execute('''UPDATE challenges SET verified=? WHERE code_hash=? AND phone=?
                           AND expires>? AND verified IS NULL''',(now,digest(match.group(1).lower()),sender,now))
        # Acknowledge only after committing. No outgoing WhatsApp message.
        return {'ok':True}
    return app

if __name__ == '__main__':
    import uvicorn
    from dotenv import load_dotenv
    load_dotenv(ROOT / '.env')
    app = create_app(os.getenv('DB_PATH',str(ROOT/'demo.sqlite3')), os.environ['WA_BUSINESS_NUMBER'], os.environ['WA_PHONE_NUMBER_ID'], os.environ['META_APP_SECRET'], os.environ['WA_VERIFY_TOKEN'])
    uvicorn.run(app,host='127.0.0.1',port=8000,proxy_headers=False)
