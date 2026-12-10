import http.server,threading,subprocess,json,pathlib,os,urllib.request,collections
root=pathlib.Path(os.environ.get('ARTEX_AUDIT_OUTPUT','/tmp/audit'));root.mkdir(exist_ok=True);os.chdir(root)
hits=collections.Counter();proxied=[]
class Target(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  hits[self.path]+=1
  body=b'<html><title>ARTEX audit fixture</title>ARTEX_AUDIT_MARKER<a href="/audit-marker">marker</a></html>'
  self.send_response(200 if self.path in ('/','/audit-marker') else 404);self.send_header('Content-Type','text/html');self.end_headers();self.wfile.write(body)
 def log_message(self,*a):pass
class Proxy(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  proxied.append(self.path)
  if not self.path.startswith('http://127.0.0.1:18080/'):
   self.send_error(403);return
  try:r=urllib.request.build_opener(urllib.request.ProxyHandler({})).open(self.path)
  except urllib.error.HTTPError as error:r=error
  self.send_response(r.status)
  for k,v in r.headers.items():
   if k.lower() not in ('connection','transfer-encoding'):self.send_header(k,v)
  self.end_headers();self.wfile.write(r.read())
 def log_message(self,*a):pass
for port,handler in [(18080,Target),(18081,Proxy)]:
 server=http.server.ThreadingHTTPServer(('127.0.0.1',port),handler);threading.Thread(target=server.serve_forever,daemon=True).start()
(root/'fixture.yaml').write_text('''id: artex-workflow-audit
info:
  name: ARTEX local workflow fixture
  author: artex-audit
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/audit-marker"
    matchers:
      - type: word
        words:
          - ARTEX_AUDIT_MARKER
''')
(root/'words.txt').write_text('audit-marker\nmissing\n')
(root/'requirements.txt').write_text('requests==2.32.5\n')
(root/'fixture-secret.txt').write_text('ARTEX_AUDIT_TOKEN_1234567890\n')
(root/'gitleaks.toml').write_text('''[[rules]]
id = "artex-audit-token"
description = "Synthetic audit marker"
regex = 'ARTEX_AUDIT_TOKEN_[0-9]{10}'
''')
commands={
'nuclei':['nuclei','-u','http://127.0.0.1:18080','-t','fixture.yaml','-jsonl','-o','nuclei.jsonl','-duc','-ni','-nc','-silent','-rl','5'],
'httpx':['httpx','-u','http://127.0.0.1:18080','-json','-o','httpx.jsonl','-silent','-duc','-title','-sc','-proxy','http://127.0.0.1:18081'],
'ffuf':['ffuf','-u','http://127.0.0.1:18080/FUZZ','-w','words.txt','-mc','200','-of','json','-o','ffuf.json','-rate','5','-noninteractive','-s','-x','http://127.0.0.1:18081'],
'katana':['katana','-u','http://127.0.0.1:18080','-d','1','-jsonl','-o','katana.jsonl','-silent','-duc','-rl','5','-proxy','http://127.0.0.1:18081'],
'gitleaks':['gitleaks','dir','.','--config','gitleaks.toml','--no-banner','--redact','--report-format','json','--report-path','gitleaks.json'],
'syft':['syft','dir:.','-o','cyclonedx-json=syft.json','--quiet'],
}
env=os.environ.copy();env['HTTP_PROXY']=env['HTTPS_PROXY']='http://127.0.0.1:18081';env['NO_PROXY']='';env['SYFT_CHECK_FOR_APP_UPDATE']='false'
results={}
for name,cmd in commands.items():
 before=sum(hits.values());before_proxy=len(proxied)
 try:
  r=subprocess.run(cmd,env=env,capture_output=True,text=True,timeout=90,stdin=subprocess.DEVNULL)
  results[name]={'exit':r.returncode,'target_requests':sum(hits.values())-before,'proxy_requests':len(proxied)-before_proxy,'stderr_tail':r.stderr[-1000:]}
  (root/(name+'.log')).write_text(r.stdout+'\n'+r.stderr)
 except subprocess.TimeoutExpired:results[name]={'error':'timeout'}
 print(name,json.dumps(results[name]),flush=True)
try:
 rows=[json.loads(s) for s in (root/'nuclei.jsonl').read_text().splitlines() if s.strip()]
 assert any(r['template-id']=='artex-workflow-audit' for r in rows)
 assert results['nuclei']['proxy_requests']>0
 assert any(r['status_code']==200 for r in map(json.loads,(root/'httpx.jsonl').read_text().splitlines()))
 assert any('audit-marker' in r['url'] for r in json.loads((root/'ffuf.json').read_text())['results'])
 assert all(results[name].get('exit')==code for name,code in [('nuclei',0),('httpx',0),('ffuf',0),('katana',0),('gitleaks',1),('syft',0)])
 assert any(r['RuleID']=='artex-audit-token' for r in json.loads((root/'gitleaks.json').read_text()))
 assert any(c['name']=='requests' for c in json.loads((root/'syft.json').read_text())['components'])
 results['assertions']='passed: nuclei match via proxy; httpx 200; ffuf marker; gitleaks synthetic token; syft requests package'
except Exception as e:results['assertions']='failed: '+repr(e)
(root/'results.json').write_text(json.dumps(results,indent=2))
print(json.dumps(results,indent=2))

if results['assertions'].startswith('failed:'):raise SystemExit(1)
