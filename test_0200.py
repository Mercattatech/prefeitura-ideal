import os,tempfile,threading,http.client,urllib.parse,io,zipfile,datetime
with tempfile.TemporaryDirectory() as tmp:
 os.environ['LOCALAPPDATA']=tmp
 import server as s, finance
 day=str(datetime.date.today())
 with s.conn() as c:
  c.execute("INSERT INTO clients VALUES(1,'Teste'),(2,'Outro')")
  c.execute("INSERT INTO vehicles VALUES(1,1,'ABC1D23','Teste'),(2,2,'XYZ9A99','Outro')")
  c.execute("INSERT INTO users(id,name,client) VALUES(1,'admin',NULL),(2,'gestor',1)")
  c.execute("INSERT INTO maint_plans(vehicle,service,interval_km,interval_days,base_km,base_date) VALUES(1,'Freios',5000,0,58000,?)",(day,))
  c.execute("INSERT INTO maint_history(plan,done_date,km,supplier,parts,labor,note,actor,recorded) VALUES(1,?,58000,'Oficina',30000,20000,'','admin',?)",(day,day))
 s.sessions.update({'admin':1,'gestor':2}); h=s.http.server.ThreadingHTTPServer(('127.0.0.1',0),s.H);threading.Thread(target=h.serve_forever,daemon=True).start()
 def req(path,data=None,token='admin'):
  con=http.client.HTTPConnection('127.0.0.1',h.server_port);con.request('POST' if data else 'GET',path,urllib.parse.urlencode(data) if data else None,{'Host':'127.0.0.1:8788','Cookie':'bt='+token,'Content-Type':'application/x-www-form-urlencoded'});r=con.getresponse();out=r.status,r.read();con.close();return out
 assert req('/finance')[0]==200
 assert b'500,00' in req('/finance')[1]
 d=dict(vehicle=1,day=day,description='Pedagio',reference='A1',amount='25.00');assert req('/finance_expense',d)[0]==303;assert req('/finance_expense',d)[0]==400;assert req('/finance_expense',d,'gestor')[0]==403
 assert req('/finance_hours',dict(vehicle=1,day=day,hours='100'))[0]==303
 assert b'XYZ9A99' not in req('/finance',token='gestor')[1]
 status,raw=req('/finance_xlsx');assert status==200;assert zipfile.ZipFile(io.BytesIO(raw)).testzip() is None
 with s.conn() as c:
  rows=finance.data(c,1,{})[3];assert sum(r[7] for r in rows)==525;assert len(rows)==2;assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
 h.shutdown();h.server_close();print('OK financeiro: 500 + 25, duplicidade, permissoes, XLSX, integridade')
