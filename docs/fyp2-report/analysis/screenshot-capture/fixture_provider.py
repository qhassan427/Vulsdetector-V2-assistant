import json, pathlib
from http.server import BaseHTTPRequestHandler, HTTPServer
root=pathlib.Path(__file__).resolve().parent  # request log and response-mode.txt live next to this script
class Handler(BaseHTTPRequestHandler):
 def do_POST(self):
  data=json.loads(self.rfile.read(int(self.headers.get('Content-Length',0))))
  mode=(root/'response-mode.txt').read_text().strip() if (root/'response-mode.txt').exists() else 'supported'
  file='D:/demo/cap/repair/main.cpp'
  verdict='uncertain' if mode=='uncertain' else 'false_positive' if mode=='false_positive' else 'supported'
  fix='int read_after_delete_vulnerable() {\n    int *value = new int(42);\n    int result = *value;\n    delete value;\n    return result;\n}'
  if mode=='invalid': fix='int read_after_delete_vulnerable() { broken syntax; }'
  if verdict!='supported': fix=''
  answer={'schema_version':2,'verdict':verdict,'explanation':'SYNTHETIC native acceptance response; no model accuracy claim. Read the saved value before deleting its allocation.','taint_flow':{'source':'new int(42)','propagator':'delete value','sink':'return *value'},'fix_suggestion':fix,'evidence':[{'file':file,'startLine':1,'endLine':5,'claim':'The source deletes value before the returned dereference.'}],'missing_context':['Synthetic abstention scenario'] if verdict=='uncertain' else [],'no_fix_reason':'Synthetic non-repair scenario' if verdict!='supported' else '', 'fix_verification':{'status':'passed','syntaxStatus':'passed','scannerStatus':'passed','regressionStatus':'passed'}}
  with (root/'fixture-provider-requests.jsonl').open('a') as out: out.write(json.dumps({'path':self.path,'model':data.get('model'),'mode':mode})+'\n')
  body=json.dumps({'message':{'role':'assistant','content':json.dumps(answer)},'done':True}).encode()
  self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def log_message(self,*args): pass
HTTPServer(('127.0.0.1',18765),Handler).serve_forever()
