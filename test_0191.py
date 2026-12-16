import os,tempfile,threading,http.client,urllib.parse,importlib,sqlite3
from pathlib import Path
with tempfile.TemporaryDirectory() as tmp:
 os.environ['LOCALAPPDATA']=tmp
 import server as s
 with s.conn() as c:
  c.execute("INSERT INTO clients VALUES(1,'Teste')")
  c.execute("INSERT INTO vehicles VALUES(1,1,'ABC1D23','Teste')")
  c.execute("INSERT INTO users(id,name,client) VALUES(1,'admin',NULL),(2,'gestor',1)")
  c.execute("INSERT INTO maint_plans(vehicle,service,interval_km,interval_days,base_km,base_date) VALUES(1,'Revisao',1000,0,49000,'2026-01-01')")
 s.sessions.update({'admin':1,'gestor':2})
 h=s.http.server.ThreadingHTTPServer(('127.0.0.1',0),s.H); threading.Thread(target=h.serve_forever,daemon=True).start()
 def req(path,data=None,token='admin'):
  con=http.client.HTTPConnection('127.0.0.1',h.server_port); headers={'Host':'127.0.0.1:8788','Cookie':'bt='+token,'Content-Type':'application/x-www-form-urlencoded'}; con.request('POST' if data is not None else 'GET',path,urllib.parse.urlencode(data) if data is not None else None,headers); r=con.getresponse(); out=(r.status,r.read().decode(),r.getheader('Location'));con.close();return out
 def odo(k,vid=1,token='admin'):return req('/maint_odo',{'vehicle':vid,'km':k},token)
 assert odo(49500)[0]==303
 assert 'Próxima' in req('/central_alerts')[1]
 assert odo(50000)[0]==303
 assert 'Vencida' in req('/central_alerts')[1]
 assert 'inferior' in odo(49500)[1]
 assert odo(50001,token='gestor')[0]==403
 assert odo(50001,token='none')[0]==401
 assert odo(50001,999)[0]==404
 assert odo('50.000')[0]==400
 assert odo(10000001)[0]==400
 with s.conn() as c:
  assert c.execute('SELECT km FROM maint_odometer').fetchone()[0]==50000
  assert [tuple(r) for r in c.execute('SELECT previous_km,km FROM maint_odo_audit ORDER BY id')]==[(None,49500),(49500,50000)]
  assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
 assert 'Histórico de odômetro' in req('/maintenance?vehicle=1')[1]
 routes='dashboard monitor clients vehicles trackers drivers ibuttons permissions identification usage history reports central_alerts alerts fences orders orders_dashboard maintenance repairs availability reservations fuel inspections conversations notices vehicle_requests vehicle_docs driver_docs users driver_accounts diagnostics capture vehicle_lab lab_map os_demo fleet_demo alert_demo docs_demo maintenance_demo'.split()
 for route in routes:
  assert req('/'+route)[0]==200,route
 h.shutdown();h.server_close()
 importlib.reload(s)
 with s.conn() as c:
  assert c.execute('SELECT km FROM maint_odometer').fetchone()[0]==50000
  assert c.execute('SELECT count(*) FROM maint_odo_audit').fetchone()[0]==2
 print('OK: odometro, permissoes, alertas, historico, persistencia e',len(routes),'rotas GET')
