import tempfile, unittest, json, hmac, hashlib, sqlite3
from urllib.parse import urlparse, parse_qs
from fastapi.testclient import TestClient
from app import create_app, connect

class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.db=self.tmp.name+'/demo.sqlite3'
        self.c=TestClient(create_app(self.db,'15550001111','business-id','app-secret','verify-secret'))
        self.phone='919876543210'
        self.d=self.c.post('/api/start',json={'phone':'+'+self.phone}).json()
        self.text=parse_qs(urlparse(self.d['url']).query)['text'][0]
    def tearDown(self): self.tmp.cleanup()
    def state(self): return self.c.get('/api/status/'+self.d['id'],headers={'Authorization':'Bearer '+self.d['poll_token']}).json()['status']
    def hook(self,sender='919876543210',mid='message-1',secret='app-secret',pid='business-id',body=None):
        msg={'id':mid,'type':'text','text':{'body':body or self.text}}
        if sender is not None: msg['from']=sender
        else: msg['user_id']='IN.example'
        p={'object':'whatsapp_business_account','entry':[{'changes':[{'field':'messages','value':{'metadata':{'phone_number_id':pid},'messages':[msg]}}]}]}
        raw=json.dumps(p).encode(); sig='sha256='+hmac.new(secret.encode(),raw,hashlib.sha256).hexdigest()
        return self.c.post('/webhook/whatsapp',content=raw,headers={'X-Hub-Signature-256':sig})
    def test_match_and_replay(self):
        self.assertEqual(self.state(),'pending'); self.assertEqual(self.hook().status_code,200); self.assertEqual(self.state(),'verified'); self.hook()
        with connect(self.db) as db: self.assertEqual(db.execute('SELECT count(*) FROM events').fetchone()[0],1)
    def test_wrong_number(self): self.hook(sender='919876543211'); self.assertEqual(self.state(),'pending')
    def test_hidden_number(self): self.hook(sender=None); self.assertEqual(self.state(),'pending')
    def test_bad_signature(self): self.assertEqual(self.hook(secret='wrong').status_code,403); self.assertEqual(self.state(),'pending')
    def test_wrong_recipient(self): self.hook(pid='other'); self.assertEqual(self.state(),'pending')
    def test_expired(self):
        with connect(self.db) as db: db.execute('UPDATE challenges SET expires=0')
        self.hook(); self.assertEqual(self.state(),'expired')
    def test_status_requires_token(self): self.assertEqual(self.c.get('/api/status/'+self.d['id']).status_code,404)
    def test_handshake(self):
        r=self.c.get('/webhook/whatsapp',params={'hub.mode':'subscribe','hub.verify_token':'verify-secret','hub.challenge':'12345'}); self.assertEqual(r.text,'12345')
    def test_wrong_code(self): self.hook(body='VERIFY '+'0'*32); self.assertEqual(self.state(),'pending')
    def test_rate_limit(self):
        for _ in range(4): self.assertEqual(self.c.post('/api/start',json={'phone':self.phone}).status_code,200)
        self.assertEqual(self.c.post('/api/start',json={'phone':self.phone}).status_code,429)
if __name__=='__main__': unittest.main()
