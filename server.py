import finance
import db as db_mod
from maintenance_demo import render as maintenance_demo_render
from docs_demo import render as docs_demo_render
from alert_demo import render as alert_demo_render
from fleet_demo import render as fleet_demo_render
from vehicle_lab import store as lab_store
from simulador_gt06 import decode as decode_gt06
import re, signal
import base64, binascii
import ipaddress, csv, io, socketserver, socket, json, datetime, random, math, sqlite3, os, secrets, hashlib, hmac, html, urllib.parse, http.server, webbrowser, threading
from pathlib import Path
from capture_config import HOST as CAP_HOST, PORT as CAP_PORT
from gt06_lab import analyze
root=db_mod.sqlite_root(); db=root/'baurutrac.sqlite3'
def conn():
 return db_mod.get_conn(db)
def pw(s,salt): return hashlib.pbkdf2_hmac('sha256',s.encode(),bytes.fromhex(salt),300000).hex()
def user_audit(c,actor,target,action):
 c.execute('INSERT INTO user_audit(recorded,actor,target,action) VALUES(?,?,?,?)',(datetime.datetime.now(datetime.timezone.utc).isoformat(),actor,target,action))
def revoke_user(uid,c=None):
 for token,owner in list(sessions.items()):
  if owner==uid:sessions.pop(token,None)
 if c is not None:
  c.execute('DELETE FROM user_sessions WHERE user_id=?',(uid,)); c.commit()
 else:
  with conn() as rc: rc.execute('DELETE FROM user_sessions WHERE user_id=?',(uid,))
if db_mod.is_postgres():
 db_mod.init_postgres_schema()
else:
 with conn() as c:
  c.executescript('CREATE TABLE IF NOT EXISTS clients(id INTEGER PRIMARY KEY,name TEXT NOT NULL); CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL,salt TEXT,hash TEXT,client INTEGER REFERENCES clients(id)); CREATE TABLE IF NOT EXISTS vehicles(id INTEGER PRIMARY KEY,client INTEGER NOT NULL REFERENCES clients(id),plate TEXT UNIQUE,model TEXT); CREATE TABLE IF NOT EXISTS trackers(id INTEGER PRIMARY KEY,client INTEGER NOT NULL REFERENCES clients(id),imei TEXT UNIQUE,chip TEXT,vehicle INTEGER UNIQUE REFERENCES vehicles(id));')
 with conn() as c:
  backup=root/'backup_antes_03.sqlite3'
  if not backup.exists():
   with sqlite3.connect(backup) as b: c.backup(b)
  c.execute('CREATE TABLE IF NOT EXISTS positions(id INTEGER PRIMARY KEY, tracker INTEGER NOT NULL REFERENCES trackers(id), vehicle INTEGER NOT NULL REFERENCES vehicles(id), client INTEGER NOT NULL REFERENCES clients(id), lat REAL NOT NULL, lon REAL NOT NULL, speed REAL NOT NULL, recorded TEXT NOT NULL, source TEXT NOT NULL)')
  c.execute('CREATE INDEX IF NOT EXISTS pos_vehicle ON positions(vehicle,id)')
 with conn() as c:
  backup=root/('backup_antes_0200_'+datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')+'.sqlite3')
  with sqlite3.connect(backup) as b: c.backup(b)
  c.execute('CREATE TABLE IF NOT EXISTS tracker_technical(tracker INTEGER PRIMARY KEY REFERENCES trackers(id), data TEXT NOT NULL, actor TEXT NOT NULL, recorded TEXT NOT NULL)')
  c.executescript("""CREATE TABLE IF NOT EXISTS alert_rules(client INTEGER PRIMARY KEY REFERENCES clients(id), speed REAL NOT NULL DEFAULT 50, offline INTEGER NOT NULL DEFAULT 30); CREATE TABLE IF NOT EXISTS work_orders(id INTEGER PRIMARY KEY, client INTEGER NOT NULL REFERENCES clients(id), vehicle INTEGER NOT NULL REFERENCES vehicles(id), driver TEXT NOT NULL, service TEXT NOT NULL, address TEXT NOT NULL, start TEXT NOT NULL, finish TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Aberta', created TEXT NOT NULL); CREATE INDEX IF NOT EXISTS os_client ON work_orders(client);""")
 with conn() as c:
  if 'active' not in [r['name'] for r in c.execute('PRAGMA table_info(users)')]:c.execute('ALTER TABLE users ADD COLUMN active INTEGER NOT NULL DEFAULT 1')
  c.execute('CREATE TABLE IF NOT EXISTS user_audit(id INTEGER PRIMARY KEY, recorded TEXT NOT NULL, actor TEXT NOT NULL, target TEXT NOT NULL, action TEXT NOT NULL)')
  c.execute('CREATE TABLE IF NOT EXISTS user_sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, created TEXT NOT NULL)')
 with conn() as c:
  c.execute('CREATE TABLE IF NOT EXISTS receiver_log(id INTEGER PRIMARY KEY, recorded TEXT, payload TEXT, result TEXT)')
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS drivers(id INTEGER PRIMARY KEY, client INTEGER NOT NULL REFERENCES clients(id), name TEXT NOT NULL, registration TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, UNIQUE(client,registration)); CREATE TABLE IF NOT EXISTS ibuttons(id INTEGER PRIMARY KEY, client INTEGER NOT NULL REFERENCES clients(id), code TEXT NOT NULL UNIQUE, status TEXT NOT NULL DEFAULT 'Disponível'); CREATE TABLE IF NOT EXISTS ibutton_assignments(id INTEGER PRIMARY KEY, ibutton INTEGER NOT NULL REFERENCES ibuttons(id), driver INTEGER NOT NULL REFERENCES drivers(id), started TEXT NOT NULL, ended TEXT); CREATE UNIQUE INDEX IF NOT EXISTS ibutton_current ON ibutton_assignments(ibutton) WHERE ended IS NULL; CREATE UNIQUE INDEX IF NOT EXISTS driver_current ON ibutton_assignments(driver) WHERE ended IS NULL;""")
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS driver_permissions(id INTEGER PRIMARY KEY, driver INTEGER NOT NULL REFERENCES drivers(id), vehicle INTEGER NOT NULL REFERENCES vehicles(id), started TEXT NOT NULL, ended TEXT, granted_by TEXT NOT NULL, revoked_by TEXT); CREATE UNIQUE INDEX IF NOT EXISTS permission_current ON driver_permissions(driver,vehicle) WHERE ended IS NULL;""")
 with conn() as c:
  c.execute("CREATE TABLE IF NOT EXISTS driver_events(id INTEGER PRIMARY KEY, client INTEGER NOT NULL REFERENCES clients(id), vehicle INTEGER NOT NULL REFERENCES vehicles(id), plate TEXT NOT NULL, code TEXT NOT NULL, driver_name TEXT NOT NULL, result TEXT NOT NULL, recorded TEXT NOT NULL, operator TEXT NOT NULL)")
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS usage_sessions(id INTEGER PRIMARY KEY, client INTEGER NOT NULL REFERENCES clients(id), vehicle INTEGER NOT NULL REFERENCES vehicles(id), driver INTEGER NOT NULL REFERENCES drivers(id), driver_name TEXT NOT NULL, code TEXT NOT NULL, started TEXT NOT NULL, ended TEXT, opened_by TEXT NOT NULL, closed_by TEXT); CREATE UNIQUE INDEX IF NOT EXISTS usage_vehicle_open ON usage_sessions(vehicle) WHERE ended IS NULL; CREATE UNIQUE INDEX IF NOT EXISTS usage_driver_open ON usage_sessions(driver) WHERE ended IS NULL;""")
 with conn() as c:
  if 'order_id' not in [r['name'] for r in c.execute('PRAGMA table_info(usage_sessions)')]:
   c.execute('ALTER TABLE usage_sessions ADD COLUMN order_id INTEGER REFERENCES work_orders(id)')
 with conn() as c:
  if 'driver_id' not in [r['name'] for r in c.execute('PRAGMA table_info(work_orders)')]:
   c.execute('ALTER TABLE work_orders ADD COLUMN driver_id INTEGER REFERENCES drivers(id)')
   # Preserve legacy records; only infer identity from an existing linked session.
   c.execute("""UPDATE work_orders SET driver_id=(SELECT MIN(u.driver) FROM usage_sessions u WHERE u.order_id=work_orders.id AND u.client=work_orders.client AND u.vehicle=work_orders.vehicle) WHERE (SELECT COUNT(DISTINCT u.driver) FROM usage_sessions u WHERE u.order_id=work_orders.id AND u.client=work_orders.client AND u.vehicle=work_orders.vehicle)=1""")
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS driver_accounts(user_id INTEGER PRIMARY KEY REFERENCES users(id), driver_id INTEGER UNIQUE NOT NULL REFERENCES drivers(id)); CREATE TABLE IF NOT EXISTS driver_order_events(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES work_orders(id), driver_id INTEGER NOT NULL REFERENCES drivers(id), action TEXT NOT NULL, recorded TEXT NOT NULL, UNIQUE(order_id,action));""")
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS os_audit(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES work_orders(id), actor TEXT NOT NULL, action TEXT NOT NULL, recorded TEXT NOT NULL); CREATE TABLE IF NOT EXISTS os_evidence(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES work_orders(id), actor TEXT NOT NULL, note TEXT NOT NULL, photo BLOB, recorded TEXT NOT NULL);""")
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS fences(id INTEGER PRIMARY KEY,client INTEGER NOT NULL REFERENCES clients(id),name TEXT NOT NULL,lat REAL NOT NULL,lon REAL NOT NULL,radius REAL NOT NULL,created TEXT NOT NULL); CREATE TABLE IF NOT EXISTS os_fences(order_id INTEGER PRIMARY KEY REFERENCES work_orders(id),fence INTEGER NOT NULL REFERENCES fences(id),linked TEXT NOT NULL);""")
 with conn() as c:
  if 'archived' not in [r['name'] for r in c.execute('PRAGMA table_info(fences)')]:
   c.execute('ALTER TABLE fences ADD COLUMN archived TEXT')
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS maint_odometer(vehicle INTEGER PRIMARY KEY REFERENCES vehicles(id),km INTEGER NOT NULL,recorded TEXT NOT NULL,actor TEXT NOT NULL); CREATE TABLE IF NOT EXISTS maint_plans(id INTEGER PRIMARY KEY,vehicle INTEGER NOT NULL REFERENCES vehicles(id),service TEXT NOT NULL,interval_km INTEGER NOT NULL,interval_days INTEGER NOT NULL,base_km INTEGER NOT NULL,base_date TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1); CREATE TABLE IF NOT EXISTS maint_history(id INTEGER PRIMARY KEY,plan INTEGER NOT NULL REFERENCES maint_plans(id),done_date TEXT NOT NULL,km INTEGER NOT NULL,supplier TEXT NOT NULL,parts INTEGER NOT NULL,labor INTEGER NOT NULL,note TEXT NOT NULL,actor TEXT NOT NULL,recorded TEXT NOT NULL);""")
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS maint_odo_audit(id INTEGER PRIMARY KEY,vehicle INTEGER NOT NULL REFERENCES vehicles(id),previous_km INTEGER,km INTEGER NOT NULL,recorded TEXT NOT NULL,actor TEXT NOT NULL);
  CREATE TRIGGER IF NOT EXISTS maint_odo_audit_insert AFTER INSERT ON maint_odometer BEGIN INSERT INTO maint_odo_audit(vehicle,previous_km,km,recorded,actor) VALUES(NEW.vehicle,NULL,NEW.km,NEW.recorded,NEW.actor); END;
  CREATE TRIGGER IF NOT EXISTS maint_odo_audit_update AFTER UPDATE ON maint_odometer BEGIN INSERT INTO maint_odo_audit(vehicle,previous_km,km,recorded,actor) VALUES(NEW.vehicle,OLD.km,NEW.km,NEW.recorded,NEW.actor); END;""")
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS fuel(id INTEGER PRIMARY KEY, vehicle INTEGER NOT NULL REFERENCES vehicles(id), driver INTEGER NOT NULL REFERENCES drivers(id), driver_name TEXT NOT NULL, day TEXT NOT NULL, km INTEGER NOT NULL, kind TEXT NOT NULL, ml INTEGER NOT NULL, unit_mills INTEGER NOT NULL, cents INTEGER NOT NULL, full INTEGER NOT NULL, actor TEXT NOT NULL, recorded TEXT NOT NULL); CREATE INDEX IF NOT EXISTS fuel_vehicle ON fuel(vehicle,day,id);""")
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS driver_profiles(driver INTEGER PRIMARY KEY REFERENCES drivers(id), data TEXT NOT NULL); CREATE TABLE IF NOT EXISTS driver_docs(id INTEGER PRIMARY KEY, driver INTEGER NOT NULL REFERENCES drivers(id), kind TEXT NOT NULL, number TEXT NOT NULL, category TEXT NOT NULL, issued TEXT NOT NULL, due TEXT NOT NULL, issuer TEXT NOT NULL, actor TEXT NOT NULL, recorded TEXT NOT NULL, superseded INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS driver_profile_audit(id INTEGER PRIMARY KEY, driver INTEGER NOT NULL REFERENCES drivers(id), actor TEXT NOT NULL, recorded TEXT NOT NULL);""")
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS vehicle_profiles(vehicle INTEGER PRIMARY KEY REFERENCES vehicles(id), data TEXT NOT NULL); CREATE TABLE IF NOT EXISTS vehicle_docs(id INTEGER PRIMARY KEY, vehicle INTEGER NOT NULL REFERENCES vehicles(id), kind TEXT NOT NULL, number TEXT NOT NULL, category TEXT NOT NULL, issued TEXT NOT NULL, due TEXT NOT NULL, issuer TEXT NOT NULL, actor TEXT NOT NULL, recorded TEXT NOT NULL, superseded INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS vehicle_profile_audit(id INTEGER PRIMARY KEY, vehicle INTEGER NOT NULL REFERENCES vehicles(id), actor TEXT NOT NULL, recorded TEXT NOT NULL);""")
 with conn() as c:
  c.execute("CREATE TABLE IF NOT EXISTS client_branding(client INTEGER PRIMARY KEY REFERENCES clients(id), label TEXT NOT NULL DEFAULT '', logo TEXT NOT NULL DEFAULT '')")

def brand_for(c,client):
 r=c.execute('SELECT c.name,b.label,b.logo FROM clients c LEFT JOIN client_branding b ON b.client=c.id WHERE c.id=?',(client,)).fetchone()
 if not r:return ''
 return '<span class="institution">'+('<img alt="Identidade institucional" src="data:image/png;base64,'+e(r['logo'])+'">' if r['logo'] else '')+e(r['label'] or r['name'])+'</span>'

VEHICLE_FIELDS={'renavam':'RENAVAM','chassis':'Chassi','year':'Ano / modelo','department':'Secretaria / departamento','uf':'UF'}
VEHICLE_DOC_TYPES=('CRLV-e','Licenciamento','IPVA','Seguro veicular','Inspeção veicular','Tacógrafo','Autorização especial','Outro')
if not db_mod.is_postgres():
 with conn() as c:
  c.execute("CREATE TABLE IF NOT EXISTS inspections(id INTEGER PRIMARY KEY,client INTEGER NOT NULL REFERENCES clients(id),vehicle INTEGER NOT NULL REFERENCES vehicles(id),driver INTEGER NOT NULL REFERENCES drivers(id),kind TEXT NOT NULL,model TEXT NOT NULL,km INTEGER NOT NULL,items TEXT NOT NULL,note TEXT NOT NULL,photo BLOB,recorded TEXT NOT NULL,actor TEXT NOT NULL,resolved TEXT)")
CHECK_MODELS={'Automóvel':['Pneus','Freios','Iluminação','Fluidos','Cintos','Documentos'],'Caminhão':['Pneus','Freios','Iluminação','Fluidos','Carga e fixação','Documentos'],'Ônibus':['Pneus','Freios','Iluminação','Portas','Saídas de emergência','Cintos','Documentos'],'Linha amarela':['Pneus ou esteiras','Freios','Fluidos','Sistema hidráulico','Implementos','Sinalização']}
if not db_mod.is_postgres():
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS repair_shops(id INTEGER PRIMARY KEY,client INTEGER NOT NULL REFERENCES clients(id),name TEXT NOT NULL,contact TEXT NOT NULL); CREATE TABLE IF NOT EXISTS repairs(id INTEGER PRIMARY KEY,vehicle INTEGER NOT NULL REFERENCES vehicles(id),inspection INTEGER UNIQUE REFERENCES inspections(id),shop INTEGER REFERENCES repair_shops(id),defect TEXT NOT NULL,priority TEXT NOT NULL,due TEXT NOT NULL,responsible TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Aberta',created TEXT NOT NULL,actor TEXT NOT NULL,done_date TEXT,parts INTEGER NOT NULL DEFAULT 0,labor INTEGER NOT NULL DEFAULT 0,note TEXT,closed_by TEXT);""")
 with conn() as c:
  c.execute("CREATE TABLE IF NOT EXISTS availability_events(id INTEGER PRIMARY KEY, vehicle INTEGER NOT NULL REFERENCES vehicles(id), state TEXT NOT NULL, note TEXT NOT NULL, actor TEXT NOT NULL, recorded TEXT NOT NULL)")
 with conn() as c:
  c.execute("CREATE TABLE IF NOT EXISTS reservations(id INTEGER PRIMARY KEY, client INTEGER NOT NULL REFERENCES clients(id), vehicle INTEGER NOT NULL REFERENCES vehicles(id), driver INTEGER NOT NULL REFERENCES drivers(id), start TEXT NOT NULL, finish TEXT NOT NULL, purpose TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Reservada', actor TEXT NOT NULL, created TEXT NOT NULL, cancelled_by TEXT, cancelled_at TEXT, cancel_reason TEXT)")
  c.execute('CREATE INDEX IF NOT EXISTS reservation_period ON reservations(vehicle,start,finish,status)')
 with conn() as c:
  c.execute("CREATE TABLE IF NOT EXISTS vehicle_requests(id INTEGER PRIMARY KEY, client INTEGER NOT NULL REFERENCES clients(id), vehicle INTEGER NOT NULL REFERENCES vehicles(id), driver INTEGER NOT NULL REFERENCES drivers(id), start TEXT NOT NULL, finish TEXT NOT NULL, purpose TEXT NOT NULL, destination TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Pendente', created TEXT NOT NULL, actor TEXT NOT NULL, decided TEXT, manager TEXT, reason TEXT, reservation INTEGER UNIQUE REFERENCES reservations(id))")
 with conn() as c:
  c.execute("CREATE TABLE IF NOT EXISTS reservation_trips(reservation INTEGER PRIMARY KEY REFERENCES reservations(id), usage INTEGER UNIQUE NOT NULL REFERENCES usage_sessions(id), departure INTEGER UNIQUE NOT NULL REFERENCES inspections(id), arrival INTEGER UNIQUE REFERENCES inspections(id))")
def pickup_allowed(r):
 local=now().astimezone(datetime.timezone(datetime.timedelta(hours=-3))).replace(tzinfo=None)
 return datetime.datetime.fromisoformat(r['start'])<=local<datetime.datetime.fromisoformat(r['finish'])
def trip_view(c,r,driver=False):
 t=c.execute('SELECT t.*,u.started,u.ended,a.km initial,b.km final FROM reservation_trips t JOIN usage_sessions u ON u.id=t.usage JOIN inspections a ON a.id=t.departure LEFT JOIN inspections b ON b.id=t.arrival WHERE t.reservation=?',(r['id'],)).fetchone()
 b=''
 if t:
  b+='<p>Retirada: '+e(localtime(t['started']))+' | Odômetro inicial: '+e(t['initial'])+' km | Checklist #'+e(t['departure'])+'</p>'
  if t['arrival']:
   end=datetime.datetime.fromisoformat(t['ended']); start=datetime.datetime.fromisoformat(t['started']); planned=datetime.datetime.fromisoformat(r['finish']).replace(tzinfo=datetime.timezone(datetime.timedelta(hours=-3)))
   b+='<p>Devolução: '+e(localtime(t['ended']))+' | Odômetro final: '+e(t['final'])+' km | Distância: '+e(t['final']-t['initial'])+' km | Duração: '+e(round((end-start).total_seconds()/60,2))+' min | Atraso: '+e(round(max(0,(end-planned).total_seconds()/60),2))+' min | Checklist #'+e(t['arrival'])+'</p>'
   a,z=[c.execute('SELECT * FROM inspections WHERE id=?',(t[k],)).fetchone() for k in ('departure','arrival')]
   ai,zi=json.loads(a['items']),json.loads(z['items']); keys=list(dict.fromkeys(list(ai)+list(zi)))
   b+='<div class="trip-summary"><h4>Comparativo de inspeções</h4><table><thead><tr><th>Item</th><th>Saída</th><th>Retorno</th><th>Comparação</th></tr></thead><tbody>'+''.join('<tr><td>'+e(k)+'</td><td>'+e(ai.get(k,'Não registrado'))+'</td><td>'+e(zi.get(k,'Não registrado'))+'</td><td>'+('Alterado' if ai.get(k)!=zi.get(k) else 'Sem alteração')+'</td></tr>' for k in keys)+'</tbody></table><p>Observações de saída: '+e(a['note'])+'</p><p>Observações de retorno: '+e(z['note'])+'</p></div>'
  elif t['ended']:b+='<p>Utilização encerrada fora do fluxo; requer conferência administrativa.</p>'
 if driver and ((not t and r['status']=='Reservada') or (t and not t['arrival'] and not t['ended'])):
  kind='Retorno' if t else 'Saída'
  if not t and not pickup_allowed(r):
   return b+'<p>Retirada disponível somente no período autorizado (horário de Brasília).</p>'
  previous=c.execute('SELECT model FROM inspections WHERE id=?',(t['departure'],)).fetchone()['model'] if t else None
  b+='<form class="trip-form" method="post" action="/trip_record"><input type="hidden" name="id" value="'+e(r['id'])+'"><h3>Checklist '+kind+'</h3><label>Categoria do veículo<select name="model" required>'+''.join('<option'+(' selected' if k==previous else '')+'>'+e(k)+'</option>' for k in CHECK_MODELS)+'</select></label><label>Odômetro '+('final' if t else 'inicial')+' (km)<input name="km" type="number" min="'+e(t['initial'] if t else 0)+'" max="9999999" required placeholder="Informe a quilometragem"></label>'
  for item in dict.fromkeys(x for items in CHECK_MODELS.values() for x in items):
   b+='<label class="trip-item" data-models="'+e(json.dumps([k for k,items in CHECK_MODELS.items() if item in items],ensure_ascii=False))+'">'+e(item)+'<select name="check_'+e(item)+'"><option value="">Selecione</option><option>Conforme</option><option>Não conforme</option><option>Não aplicável</option></select></label>'
  b+='<label>Observações<textarea name="note" maxlength="2000" placeholder="Descreva eventuais irregularidades"></textarea></label><button>'+('Registrar devolução' if t else 'Registrar retirada (teste)')+'</button></form>'
  b+="""<script>(()=>{const f=document.currentScript.previousElementSibling,m=f.elements.model;function draw(){f.querySelectorAll('.trip-item').forEach(l=>{const on=JSON.parse(l.dataset.models).includes(m.value);l.hidden=!on;const x=l.querySelector('select');x.disabled=!on;x.required=on})}m.addEventListener('change',draw);draw()})();</script>"""

 return b
def request_period(d):
 a,b=[datetime.datetime.fromisoformat(d[k]) for k in ('start','finish')]
 assert a.tzinfo is None and b.tzinfo is None and a<b and a>=now().replace(tzinfo=None)-datetime.timedelta(hours=3),'Período inválido ou início no passado.'
 return a.isoformat(timespec='seconds'),b.isoformat(timespec='seconds')
def request_permission(c,v,dr):
 assert v and dr and dr['active'] and v['client']==dr['client'],'Motorista ou veículo inválido.'
 assert c.execute('SELECT 1 FROM driver_permissions WHERE driver=? AND vehicle=? AND ended IS NULL',(dr['id'],v['id'])).fetchone(),'Motorista sem autorização vigente.'
def request_checks(c,v,dr,a,b):
 request_permission(c,v,dr)
 assert availability(c,v)[0]=='Sem restrição registrada','Veículo com restrição atual.'
 for key,val in [('vehicle',v['id']),('driver',dr['id'])]:
  assert not c.execute("SELECT 1 FROM reservations WHERE status='Reservada' AND "+key+"=? AND start<? AND finish>?",(val,b,a)).fetchone(),'Conflito de reserva do '+('veículo' if key=='vehicle' else 'motorista')+'.'
 assert not c.execute("SELECT 1 FROM work_orders WHERE client=? AND (vehicle=? OR driver_id=?) AND status IN ('Aberta','Em execução') AND datetime(start)<datetime(?) AND datetime(finish)>datetime(?)",(v['client'],v['id'],dr['id'],b,a)).fetchone(),'Conflito com ordem de serviço.'
 assert not c.execute('SELECT 1 FROM usage_sessions WHERE driver=? AND ended IS NULL',(dr['id'],)).fetchone(),'Motorista em utilização atual.'
 return request_document_warnings(c,v,dr,b)
def request_document_warnings(c,v,dr,b):
 day=b[:10]; warnings=[]
 cn=c.execute("SELECT * FROM driver_docs WHERE driver=? AND kind='CNH' AND superseded=0",(dr['id'],)).fetchall()
 if not cn or not any(r['due'] and r['due']>=day for r in cn):warnings.append('CNH sem validade cadastrada até o término ou vencida.')
 else:warnings.append('Conferir categoria CNH e compatibilidade com o veículo: '+', '.join(r['category'] for r in cn))
 lic=c.execute("SELECT * FROM vehicle_docs WHERE vehicle=? AND kind='Licenciamento' AND superseded=0",(v['id'],)).fetchall()
 if not any(r['due'] and r['due']>=day for r in lic):warnings.append('Licenciamento sem prazo válido até o término.')
 for tab,key,val in [('driver_docs','driver',dr['id']),('vehicle_docs','vehicle',v['id'])]:
  for r in c.execute('SELECT * FROM '+tab+" WHERE "+key+"=? AND superseded=0 AND due<>'' AND due<?",(val,day)):warnings.append(r['kind']+' vencido ou a vencer antes do término.')
 return warnings
def planned_br(value):
 try:return datetime.datetime.fromisoformat(value).strftime('%d/%m/%Y %H:%M')
 except (ValueError,TypeError):return value or ''
if not db_mod.is_postgres():
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS notices(id INTEGER PRIMARY KEY,client INTEGER NOT NULL REFERENCES clients(id),title TEXT NOT NULL,message TEXT NOT NULL,priority TEXT NOT NULL,actor TEXT NOT NULL,created TEXT NOT NULL); CREATE TABLE IF NOT EXISTS notice_recipients(notice INTEGER NOT NULL REFERENCES notices(id),driver INTEGER NOT NULL REFERENCES drivers(id),read_at TEXT,PRIMARY KEY(notice,driver));""")
 with conn() as c:
  if 'order_id' not in [r[1] for r in c.execute('PRAGMA table_info(notices)')]: c.execute('ALTER TABLE notices ADD COLUMN order_id INTEGER REFERENCES work_orders(id)')
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS conversations(id INTEGER PRIMARY KEY,client INTEGER NOT NULL REFERENCES clients(id),driver INTEGER NOT NULL REFERENCES drivers(id),vehicle INTEGER REFERENCES vehicles(id),order_id INTEGER REFERENCES work_orders(id),category TEXT NOT NULL,priority TEXT NOT NULL,title TEXT NOT NULL); CREATE TABLE IF NOT EXISTS conversation_messages(id INTEGER PRIMARY KEY,thread INTEGER NOT NULL REFERENCES conversations(id),side TEXT NOT NULL,actor TEXT NOT NULL,message TEXT NOT NULL,photo BLOB,created TEXT NOT NULL,read_at TEXT);""")
def conversation_view(c,u,da=None):
 b='<p>Comunicação interna de teste. Não substitui atendimento de emergência. Use dados fictícios.</p>'
 def fields():return '<textarea name="message" required maxlength="2000" placeholder="Mensagem"></textarea><label>Foto opcional<input type="file" accept="image/*" class="chatphoto"></label><input type="hidden" name="photo"><small class="photomsg"></small><button>Enviar</button>'
 if da:
  vv=c.execute('SELECT v.* FROM vehicles v JOIN driver_permissions p ON p.vehicle=v.id WHERE p.driver=? AND p.ended IS NULL AND v.client=?',(da['id'],da['client'])).fetchall()
  b+='<form method="post" action="/conversation_new"><h3>Nova mensagem ao gestor</h3><label>Veículo opcional<select name="vehicle"><option value="">Sem vínculo</option>'+''.join('<option value="'+str(v['id'])+'">'+e(v['plate'])+'</option>' for v in vv)+'</select></label><label>OS opcional<input type="number" name="order_id" min="1"></label><label>Categoria<select name="category"><option>Operacional</option><option>Mecânica</option><option>Administrativa</option><option>Acidente ou ocorrência</option></select></label><label>Prioridade<select name="priority"><option>Normal</option><option>Importante</option><option>Urgente</option></select></label><input name="title" required maxlength="120" placeholder="Assunto">'+fields()+'</form>'
 rows=c.execute('SELECT t.*,d.name driver_name,cl.name client_name,v.plate FROM conversations t JOIN drivers d ON d.id=t.driver JOIN clients cl ON cl.id=t.client LEFT JOIN vehicles v ON v.id=t.vehicle '+('WHERE t.driver=? AND t.client=?' if da else '')+' ORDER BY t.id DESC',(da['id'],da['client']) if da else ()).fetchall()
 side='driver' if da else 'manager'
 for t in rows:
  b+='<section class="notice '+('urgent' if t['priority']=='Urgente' else '')+'"><h3>#'+str(t['id'])+' — '+e(t['title'])+'</h3><p>'+e(t['client_name'])+' | '+e(t['driver_name'])+' | '+e(t['category'])+' | '+e(t['priority'])+' | '+e(t['plate'])+' | OS '+e(t['order_id'])+'</p>'
  for m in c.execute('SELECT * FROM conversation_messages WHERE thread=? ORDER BY id',(t['id'],)):
   b+='<div><p><strong>'+e(m['actor'])+'</strong> | '+e(localtime(m['created']))+'</p><p class="notice-message">'+e(m['message'])+'</p>'
   if m['photo']:b+='<img alt="Foto anexada" style="max-width:100%;max-height:320px" src="data:image/jpeg;base64,'+base64.b64encode(m['photo']).decode()+'">'
   b+='<p>'+('Leitura confirmada: '+e(localtime(m['read_at'])) if m['read_at'] else 'Não lido')+'</p>'
   if m['side']!=side and not m['read_at']:b+='<form method="post" action="/conversation_read"><input type="hidden" name="id" value="'+str(m['id'])+'"><button>Confirmar leitura</button></form>'
   b+='</div>'
  b+='<form method="post" action="/conversation_reply"><input type="hidden" name="id" value="'+str(t['id'])+'">'+fields()+'</form></section>'
 b+='<button onclick="window.print()">Imprimir / Salvar PDF</button>'
 b+="""<script>for(const f of document.querySelectorAll('form:has(.chatphoto)')){const file=f.querySelector('.chatphoto'),btn=f.querySelector('button'),msg=f.querySelector('.photomsg');file.onchange=async()=>{f.elements.photo.value='';btn.disabled=true;try{if(file.files.length){const im=await createImageBitmap(file.files[0]);const cv=document.createElement('canvas'),scale=Math.min(1,1200/Math.max(im.width,im.height));cv.width=Math.max(1,Math.round(im.width*scale));cv.height=Math.max(1,Math.round(im.height*scale));cv.getContext('2d').drawImage(im,0,0,cv.width,cv.height);const data=cv.toDataURL('image/jpeg',0.7).split(',')[1];if(data.length>1400000)throw Error();f.elements.photo.value=data;msg.textContent='Foto pronta';}else msg.textContent='Sem foto';btn.disabled=false;}catch(e){msg.textContent='Foto inválida. Escolha outra ou remova a seleção.';}}}</script>"""
 return b

def notice_view(c,u,da=None,filters=None):
 if da:
  rows=c.execute('SELECT n.*,r.read_at FROM notices n JOIN notice_recipients r ON r.notice=n.id WHERE r.driver=? AND n.client=? ORDER BY r.read_at IS NOT NULL,n.id DESC',(da['id'],da['client'])).fetchall()
  b='<h3>Comunicados do gestor</h3><p>'+str(sum(not r['read_at'] for r in rows))+' não lidos</p>'
  for r in rows:
   b+='<section class="notice '+('urgent' if r['priority'] in ('Alta','Urgente') else 'important' if r['priority']=='Importante' else '')+'"><h3>'+e(r['title'])+'</h3><p>'+e(r['priority'])+' | '+e(r['actor'])+' | '+e(localtime(r['created']))+'</p><p class="notice-message">'+e(r['message'])+'</p>'+('<p>OS vinculada: #'+str(r['order_id'])+'</p>' if r['order_id'] else '')
   b+=('<p>Leitura confirmada: '+e(localtime(r['read_at']))+'</p>') if r['read_at'] else '<form method="post" action="/notice_read"><input type="hidden" name="id" value="'+str(r['id'])+'"><button>Confirmar leitura</button></form>'
   b+='</section>'
  return b+'<h3>Decisões e reservas</h3>'+request_view(c,u,da,'notices')+'<button onclick="window.print()">Imprimir / Salvar PDF</button>'
 clients=c.execute('SELECT * FROM clients ORDER BY name').fetchall(); drivers=c.execute('SELECT d.*,c.name cname FROM drivers d JOIN clients c ON c.id=d.client WHERE d.active=1 ORDER BY c.name,d.name').fetchall()
 b='<p>Comunicados internos. Confirmação manual de leitura; sem envio externo.</p><form class="notice-form" method="post" action="/notice_send"><label>Destinatário<select name="target" required><option value="">Selecione</option>'+''.join('<option value="c'+str(r['id'])+'">Todos os motoristas — '+e(r['name'])+'</option>' for r in clients)+''.join('<option value="d'+str(r['id'])+'">'+e(r['cname']+' — '+r['name'])+'</option>' for r in drivers)+'</select></label><label>Prioridade<select name="priority"><option>Normal</option><option>Importante</option><option>Urgente</option></select></label><label>OS opcional (número)<input name="order_id" type="number" min="1"></label><label>Assunto<input name="title" required maxlength="120"></label><label>Mensagem<textarea name="message" required maxlength="2000" rows="4"></textarea></label><button>Enviar comunicado</button></form><h3>Histórico de envio e leitura</h3>'
 f=filters or {}; get=lambda k:f.get(k,[''])[0]; cf,df,lo,hi,pr,st=(get(k) for k in ('client','driver','from','to','priority','state'))
 def opts(rows,val):return ''.join('<option value="'+e(str(r['id']))+'"'+(' selected' if str(r['id'])==val else '')+'>'+e(r['name'])+'</option>' for r in rows)
 def choices(values,val):return ''.join('<option'+(' selected' if x==val else '')+'>'+e(x)+'</option>' for x in values)
 b+='<form class="notice-filter" method="get" action="/notices"><label>Cliente <select name="client"><option value="">Todos</option>'+opts(clients,cf)+'</select></label> <label>Motorista <select name="driver"><option value="">Todos</option>'+opts(drivers,df)+'</select></label> <label>De <input type="date" name="from" value="'+e(lo)+'"></label> <label>Até <input type="date" name="to" value="'+e(hi)+'"></label> <select name="priority"><option value="">Todas as prioridades</option>'+choices(['Normal','Importante','Urgente','Alta'],pr)+'</select> <select name="state"><option value="">Todas as leituras</option>'+choices(['Lido','Não lido'],st)+'</select> <button>Filtrar</button></form>'
 b+='<p>Período: '+e(lo or 'Início')+' a '+e(hi or 'Sem limite')+' | Emitido: '+e(localtime(now().isoformat()))+' (Brasília)</p>'
 items=[]
 for r in c.execute('SELECT n.*,c.name cname FROM notices n JOIN clients c ON c.id=n.client ORDER BY n.id DESC'):
  day=now().fromisoformat(r['created']).astimezone(datetime.timezone(datetime.timedelta(hours=-3))).date().isoformat()
  if (cf and str(r['client'])!=cf) or (lo and day<lo) or (hi and day>hi) or (pr and r['priority']!=pr):continue
  recipients=[x for x in c.execute('SELECT d.id,d.name,r.read_at FROM notice_recipients r JOIN drivers d ON d.id=r.driver WHERE r.notice=? ORDER BY d.name',(r['id'],)) if (not df or str(x['id'])==df) and (not st or bool(x['read_at'])==(st=='Lido'))]
  if recipients:items.append((r,recipients))
 total=sum(len(xs) for r,xs in items); read=sum(bool(x['read_at']) for r,xs in items for x in xs)
 b+='<p><strong>Comunicados: '+str(len(items))+' | Destinatários (envios): '+str(total)+' | Lidos: '+str(read)+' | Não lidos: '+str(total-read)+'</strong></p>'
 for r,xs in items:
  b+='<section class="notice '+('urgent' if r['priority'] in ('Alta','Urgente') else 'important' if r['priority']=='Importante' else '')+'"><h3>'+e(r['title'])+'</h3><p>'+e(r['cname'])+' | '+e(r['priority'])+' | '+e(localtime(r['created']))+' | '+e(r['actor'])+'</p><p class="notice-message">'+e(r['message'])+'</p>'+('<p>OS vinculada: #'+str(r['order_id'])+'</p>' if r['order_id'] else '')+'<ul>'
  for x in xs:b+='<li>'+e(x['name'])+' — '+(e(localtime(x['read_at'])) if x['read_at'] else 'Não lido')+'</li>'
  b+='</ul></section>'
 return b+'<button onclick="window.print()">Imprimir / Salvar PDF</button>'
def portal_home(c,da):
 args=(da['id'],da['client'])
 orders=c.execute("SELECT COUNT(*) FROM work_orders WHERE driver_id=? AND client=? AND status IN ('Aberta','Em execução')",args).fetchone()[0]
 pending=c.execute("SELECT COUNT(*) FROM vehicle_requests WHERE driver=? AND client=? AND status='Pendente'",args).fetchone()[0]
 reservations=c.execute("SELECT COUNT(*) FROM reservations r JOIN vehicle_requests q ON q.reservation=r.id WHERE q.driver=? AND q.client=? AND r.status IN ('Reservada','Em utilização')",args).fetchone()[0]
 latest=c.execute('SELECT q.*,v.plate FROM vehicle_requests q JOIN vehicles v ON v.id=q.vehicle WHERE q.driver=? AND q.client=? ORDER BY q.id DESC LIMIT 1',args).fetchone()
 cards=[('/my_orders','▤','Ordens de serviço',str(orders)+' em aberto'),('/vehicle_requests','＋','Solicitar veículo',str(pending)+' pendentes'),('/vehicle_requests?view=reservations','▦','Minhas reservas',str(reservations)+' ativas'),('/inspections?kind=saida','✓','Checklist de saída','Inspeção avulsa'),('/inspections?kind=retorno','↩','Checklist de retorno','Inspeção avulsa'),('/notices','!','Avisos do gestor',str(c.execute('SELECT COUNT(*) FROM notice_recipients r JOIN notices n ON n.id=r.notice WHERE r.driver=? AND n.client=? AND r.read_at IS NULL',args).fetchone()[0])+' não lidos')]
 b='<div class="portal-grid">'+''.join('<a href="'+e(url)+'"><span class="portal-icon" aria-hidden="true">'+e(icon)+'</span><strong>'+e(label)+'</strong><small>'+e(detail)+'</small></a>' for url,icon,label,detail in cards)+'</div>'
 if latest:b+='<section class="portal-latest"><h3>Última solicitação</h3><p>#'+e(latest['id'])+' — '+e(latest['plate'])+' — '+e(latest['status'])+'</p><p>'+e(latest['reason'] or '')+'</p></section>'
 return b
def request_view(c,u,da=None,view=""):
 body='<p>Ambiente de teste. Solicitação pendente não reserva veículo. Decisão administrativa não autoriza circulação.</p>'
 if da:
  vehicles=c.execute('SELECT v.* FROM vehicles v JOIN driver_permissions p ON p.vehicle=v.id WHERE p.driver=? AND p.ended IS NULL AND v.client=?',(da['id'],da['client'])).fetchall()
  if vehicles and not view:body+='<h3>Solicitar veículo</h3><form method="post" action="/request_add"><label>Veículo</label><select name="vehicle" required>'+''.join('<option value="'+e(v['id'])+'">'+e(v['plate']+' — '+v['model'])+'</option>' for v in vehicles)+'</select><label>Retirada</label><input type="datetime-local" name="start" required><label>Devolução</label><input type="datetime-local" name="finish" required><label>Finalidade</label><input name="purpose" required maxlength="500" placeholder="Finalidade"><label>Destino</label><input name="destination" required maxlength="500" placeholder="Destino"><button>Enviar solicitação</button></form>'
  elif not view:body+='<p>Nenhum veículo autorizado.</p>'
  rows=c.execute('SELECT r.*,v.plate,d.name motorista FROM vehicle_requests r JOIN vehicles v ON v.id=r.vehicle JOIN drivers d ON d.id=r.driver WHERE r.driver=? AND r.client=? ORDER BY r.id DESC',(da['id'],da['client'])).fetchall()
 else:
  rows=c.execute('SELECT r.*,v.plate,d.name motorista FROM vehicle_requests r JOIN vehicles v ON v.id=r.vehicle JOIN drivers d ON d.id=r.driver ORDER BY r.id DESC').fetchall()
 if da and view=='reservations':rows=[r for r in rows if r['reservation']]
 if da and view=='notices':rows=[r for r in rows if r['decided']]
 body+='<h3>'+('Minhas solicitações' if da else 'Solicitações de veículos')+'</h3><p>'+ ' | '.join(k+': '+str(sum(r['status']==k for r in rows)) for k in ('Pendente','Autorizada','Recusada','Cancelada'))+'</p>'
 for r in rows:
  body+='<section><h3>#'+e(r['id'])+' — '+e(r['status'])+'</h3><p>'+e(r['motorista'])+' | '+e(r['plate'])+' | '+e(planned_br(r['start']))+' até '+e(planned_br(r['finish']))+'</p><p>'+e(r['purpose'])+' — '+e(r['destination'])+'</p><p>Solicitada: '+e(localtime(r['created']))+'</p>'
  if r['decided']:body+='<p>Decisão: '+e(r['manager'])+' | '+e(localtime(r['decided']))+' | '+e(r['reason'] or '')+'</p>'
  if r['reservation']:
   res=c.execute('SELECT * FROM reservations WHERE id=?',(r['reservation'],)).fetchone();body+='<p>Reserva #'+e(r['reservation'])+' — '+e(res['status'])+'</p>'+trip_view(c,res,bool(da))
  if r['status']=='Pendente':
   if da:body+='<form method="post" action="/request_cancel"><input type="hidden" name="id" value="'+e(r['id'])+'"><button>Cancelar solicitação</button></form>'
   else:
    v=c.execute('SELECT * FROM vehicles WHERE id=?',(r['vehicle'],)).fetchone();dr=c.execute('SELECT * FROM drivers WHERE id=?',(r['driver'],)).fetchone()
    try:request_checks(c,v,dr,r['start'],r['finish']);body+='<p>Sem conflito atual identificado.</p>'
    except AssertionError as exc:body+='<p>Impedimento: '+e(str(exc))+'</p>'
    body+='<p>'+e(' | '.join(request_document_warnings(c,v,dr,r['finish'])))+'</p><form method="post" action="/request_decide"><input type="hidden" name="id" value="'+e(r['id'])+'"><input name="reason" maxlength="500" placeholder="Justificativa / conferência"><label><input type="checkbox" name="review" value="1"> Conferi documentação e categoria</label><button name="decision" value="approve">Autorizar</button><button name="decision" value="reject">Recusar</button></form>'
  body+='</section><hr>'
 return '<div class="request-page">'+body+'<button onclick="window.print()">Imprimir / Salvar PDF</button></div>'
def availability(c,v):
 vid=v['id']; reasons=[]
 manual=c.execute('SELECT * FROM availability_events WHERE vehicle=? ORDER BY id DESC LIMIT 1',(vid,)).fetchone()
 blocked=manual and manual['state']=='Indisponível administrativamente'
 if manual and manual['state']!='Liberar restrição': reasons.append(manual['state']+': '+manual['note'])
 repairs=c.execute("SELECT * FROM repairs WHERE vehicle=? AND status IN ('Aberta','Em execução')",(vid,)).fetchall()
 active=any(r['status']=='Em execução' for r in repairs)
 reasons.extend('Corretiva #'+str(r['id'])+' '+r['status']+': '+r['defect'] for r in repairs)
 uses=c.execute('SELECT * FROM usage_sessions WHERE vehicle=? AND ended IS NULL',(vid,)).fetchall()
 orders=c.execute("SELECT * FROM work_orders WHERE vehicle=? AND client=? AND status='Em execução'",(vid,v['client'])).fetchall()
 reasons.extend('Utilização #'+str(r['id'])+' (registro de teste)' for r in uses)
 reasons.extend('OS #'+str(r['id'])+' em execução' for r in orders)
 for r in c.execute('SELECT * FROM inspections WHERE vehicle=? AND resolved IS NULL',(vid,)):
  if 'Não conforme' in json.loads(r['items']).values(): reasons.append('Checklist #'+str(r['id'])+' não tratado'); blocked=True
 preventive=manual and manual['state']=='Em manutenção preventiva'
 state='Em manutenção corretiva' if active else 'Em manutenção preventiva' if preventive else 'Indisponível administrativamente' if blocked or repairs else 'Em utilização' if uses or orders else 'Sem restrição registrada'
 if (uses or orders) and (active or preventive or blocked or repairs): reasons.append('ATENÇÃO: utilização/OS simultânea com restrição')
 return state,reasons
def inspection_form(c,vehicles,drivers,locked_driver=None):
 def opts(rows,key):return ''.join('<option value="'+str(r['id'])+'">'+e(r[key])+'</option>' for r in rows)
 b='<form class="inspection-form" method="post" action="/inspection_add"><label>Veículo</label><select name="vehicle" required>'+opts(vehicles,'plate')+'</select><label>Motorista</label>'+('<p class="locked-driver">'+e(locked_driver['name'])+'</p><input type="hidden" name="driver" value="'+e(locked_driver['id'])+'">' if locked_driver else '<select name="driver" required>'+opts(drivers,'name')+'</select>')+'<label>Tipo de inspeção</label><select name="kind"><option>Saída</option><option>Retorno</option></select><label>Categoria do veículo</label><select name="model" id="checkmodel">'+''.join('<option>'+e(k)+'</option>' for k in CHECK_MODELS)+'</select><label>Odômetro (km)</label><input name="km" type="number" min="0" max="9999999" required placeholder="Informe a quilometragem"><div id="checkitems"></div><textarea name="note" maxlength="2000" placeholder="Observações"></textarea><label>Foto opcional</label><input type="file" accept="image/*" id="checkphoto"><input type="hidden" name="photo"><button>Registrar inspeção</button></form>'
 b+="""<script>const models="""+json.dumps(CHECK_MODELS,ensure_ascii=False)+""";const m=document.getElementById('checkmodel'), box=document.getElementById('checkitems');function draw(){box.replaceChildren();models[m.value].forEach((item,i)=>{let l=document.createElement('label');l.textContent=item;let s=document.createElement('select');s.name='item'+i;s.required=true;['','Conforme','Não conforme','Não aplicável'].forEach(v=>{let o=new Option(v||'Selecione',v);s.add(o)});l.append(s);box.append(l)})}m.onchange=draw;draw();const f=m.form,p=document.getElementById('checkphoto'),btn=f.querySelector('button');p.onchange=async()=>{btn.disabled=true;f.elements.photo.value='';try{if(p.files.length){const im=await createImageBitmap(p.files[0]);const cv=document.createElement('canvas');const k=Math.min(1,1000/Math.max(im.width,im.height));cv.width=Math.max(1,Math.round(im.width*k));cv.height=Math.max(1,Math.round(im.height*k));cv.getContext('2d').drawImage(im,0,0,cv.width,cv.height);f.elements.photo.value=cv.toDataURL('image/jpeg',0.7).split(',')[1]}}catch(err){p.value='';alert('Foto não carregada; selecione novamente.')}finally{btn.disabled=false}};</script>"""
 return b
def vehicle_doc_rows(c,client=None):
 return c.execute("SELECT d.*,x.plate,x.client,cl.name cliente FROM vehicle_docs d JOIN vehicles x ON x.id=d.vehicle JOIN clients cl ON cl.id=x.client WHERE d.superseded=0"+(' AND x.client=?' if client is not None else ''),() if client is None else (client,)).fetchall()
def vehicle_doc_summary(c,client=None):
 rows=vehicle_doc_rows(c,client); scope=' WHERE client=?' if client is not None else ''; args=() if client is None else (client,)
 total=c.execute('SELECT COUNT(*) FROM vehicles'+scope,args).fetchone()[0]; days=[doc_days(r['due']) for r in rows]
 missing=total-len({r['vehicle'] for r in rows if r['kind']=='Licenciamento' and r['due']})
 items=[('Veículos cadastrados',total),('Documentos vencidos',sum(n is not None and n<0 for n in days)),('A vencer em até 60 dias',sum(n is not None and 0<=n<=60 for n in days)),('Veículos sem licenciamento com prazo',missing)]
 return '<h3>Documentação dos veículos</h3><div class="stats">'+''.join('<div>'+e(k)+'<h2>'+e(v)+'</h2></div>' for k,v in items)+'</div><p>Controle manual administrativo; não comprova regularidade oficial. IPVA e demais exigências conforme aplicabilidade.</p>'
PROFILE_FIELDS={'cpf':'CPF','rg':'RG','birth':'Nascimento','phone':'Telefone','email':'E-mail','address':'Endereço','department':'Secretaria / departamento','admission':'Admissão','employment':'Vínculo','ear':'EAR','restriction':'Restrições administrativas da CNH'}
DOC_TYPES=('CNH','Exame de aptidão física e mental','Avaliação psicológica','Exame toxicológico','ASO admissional','ASO periódico','Curso transporte coletivo','Curso transporte escolar','MOPP','Capacitação de máquinas','Outro')
def doc_status(due):
 if not due:return 'Sem prazo informado'
 n=(datetime.date.fromisoformat(due)-maint_today()).days
 return 'Vencido' if n<0 else 'Vence hoje' if n==0 else 'Até 7 dias' if n<=7 else 'Até 15 dias' if n<=15 else 'Até 30 dias' if n<=30 else 'Até 60 dias' if n<=60 else 'Regular'
def doc_rows(c,client=None):
 return c.execute("SELECT d.*,x.name motorista,x.client,cl.name cliente FROM driver_docs d JOIN drivers x ON x.id=d.driver JOIN clients cl ON cl.id=x.client WHERE d.superseded=0 AND x.active=1"+(' AND x.client=?' if client is not None else ''),() if client is None else (client,)).fetchall()
def doc_badge(status):
 color='#17664b' if status=='Regular' else '#b42318' if status=='Vencido' else '#a65a00' if status in ('Vence hoje','Até 7 dias','Até 15 dias','Até 30 dias') else '#806000' if status=='Até 60 dias' else '#526579'
 return '<strong style="color:'+color+'">'+e(status)+'</strong>'
def doc_days(due):
 return (datetime.date.fromisoformat(due)-maint_today()).days if due else None
def brdate(value):
 return datetime.date.fromisoformat(value).strftime('%d/%m/%Y') if value else '—'
def doc_summary(c,client=None):
 rows=doc_rows(c,client); scope=' AND x.client=?' if client is not None else ''; args=() if client is None else (client,)
 total=c.execute('SELECT COUNT(*) FROM drivers x WHERE active=1'+scope,args).fetchone()[0]
 missing=c.execute("SELECT COUNT(*) FROM drivers x WHERE active=1 AND NOT EXISTS(SELECT 1 FROM driver_docs d WHERE d.driver=x.id AND d.kind='CNH' AND d.superseded=0 AND d.due<>'')"+scope,args).fetchone()[0]
 days=[doc_days(r['due']) for r in rows]; items=[('Motoristas ativos',total),('Documentos vencidos',sum(n is not None and n<0 for n in days)),('A vencer em até 60 dias',sum(n is not None and 0<=n<=60 for n in days)),('Motoristas sem CNH com validade',missing)]
 return '<h3>Documentação dos motoristas</h3><div class="stats">'+''.join('<div>'+e(k)+'<h2>'+e(v)+'</h2></div>' for k,v in items)+'</div><p>Consulta administrativa atual, independente do período e veículo. Sem bloqueio ou envio externo.</p>'
FUEL_TYPES=('Gasolina','Etanol','Diesel S10','Diesel S500','Flex - gasolina','Flex - etanol')
def fuel_metrics(rows):
 prev=None; ml=cost=0; kinds=set(); result={}
 for r in rows:
  if prev is not None:
   ml+=r['ml']; cost+=r['cents']; kinds.add(r['kind'])
   if r['full']:
    km=r['km']-prev['km']
    if km>0 and ml>0: result[r['id']]=(km,km/(ml/1000) if len(kinds)==1 else None,cost/100/km)
  if r['full']: prev=r; ml=cost=0; kinds=set()
 return result
def maint_today(): return (now()-datetime.timedelta(hours=3)).date()
def maint_status(p,km,today):
 due_km=p['base_km']+p['interval_km'] if p['interval_km'] else None
 due_date=datetime.date.fromisoformat(p['base_date'])+datetime.timedelta(days=p['interval_days']) if p['interval_days'] else None
 gaps=[(due_km-km,500)] if due_km is not None and km is not None else []
 if due_date: gaps.append(((due_date-today).days,30))
 status='Arquivado' if not p['active'] else 'Vencida' if any(x<=0 for x,y in gaps) else 'Próxima' if any(x<=y for x,y in gaps) else 'Sem odômetro' if due_km is not None and km is None else 'Em dia'
 return due_km,due_date,status
def fence_samples(c,f,vehicle,start=None,end=None):
 start=max((start or f['created'],f['created']),key=datetime.datetime.fromisoformat); end=end or now().isoformat()
 if f['archived']: end=min(end,f['archived'],key=datetime.datetime.fromisoformat)
 pts=c.execute("SELECT * FROM positions WHERE client=? AND vehicle=? AND source='SIMULADO' AND julianday(recorded)>=julianday(?) AND julianday(recorded)<=julianday(?) ORDER BY julianday(recorded),id",(f['client'],vehicle,start,end)).fetchall()
 events=[]; dwell=0; prev=None; inside=False
 for r in pts:
  state=distance(f,r)*1000<=f['radius']
  dt=(datetime.datetime.fromisoformat(r['recorded'])-datetime.datetime.fromisoformat(prev['recorded'])).total_seconds() if prev else 0
  if not prev or not 0<dt<=300: action='Observado dentro' if state else 'Observado fora'
  elif state!=inside: action='Entrada observada' if state else 'Saída observada'
  else:
   action=''
   if state: dwell+=dt
  if action: events.append((r['recorded'],action))
  prev=r; inside=state
 return pts,events,dwell

def fence_report(c,o):
 f=c.execute('SELECT f.*,l.linked FROM os_fences l JOIN fences f ON f.id=l.fence WHERE l.order_id=? AND f.client=?',(o['id'],o['client'])).fetchone()
 if not f:return ''
 ev={r['action']:r['recorded'] for r in c.execute('SELECT * FROM driver_order_events WHERE order_id=?',(o['id'],))}
 out='<h3>Cerca da OS — SIMULAÇÃO</h3><p>'+e(f['name'])+' | Raio: '+e(f['radius'])+' m</p>'
 if 'Iniciada' not in ev:return out+'<p>Sem início declarado.</p>'
 end=ev.get('Finalizada')
 if not end and o['status'] in ('Concluída','Cancelada'):
  closed=c.execute("SELECT recorded FROM os_audit WHERE order_id=? AND (action LIKE '%→ Concluída' OR action LIKE '%→ Cancelada') ORDER BY id DESC LIMIT 1",(o['id'],)).fetchone()
  if not closed:return out+'<p>Encerramento sem horário verificável; cálculo indisponível.</p>'
  end=closed['recorded']
 pts,events,dwell=fence_samples(c,f,o['vehicle'],max(ev['Iniciada'],f['linked'],key=datetime.datetime.fromisoformat),end)
 inside=[r for r in pts if distance(f,r)*1000<=f['radius']]
 out+='<p>Local programado: '+e(o['address'])+' | Cerca vinculada manualmente (endereço não geocodificado).</p>'
 out+='<p>Amostras internas: '+e(len(inside))+' de '+e(len(pts))+' | Permanência estimada: '+e(round(dwell/60,2))+' min</p>'
 tz=datetime.timezone(datetime.timedelta(hours=-3))
 for label,action,key in [('Primeira entrada observada','Entrada observada','start'),('Última saída observada','Saída observada','finish')]:
  matches=[t for t,a in events if a==action]; t=(matches[0] if key=='start' else matches[-1]) if matches else None
  out+='<p>'+label+': '+e(localtime(t) if t else 'Não observada')
  if t:
   planned=datetime.datetime.fromisoformat(o[key]).replace(tzinfo=tz)
   delta=(datetime.datetime.fromisoformat(t)-planned).total_seconds()/60
   out+=' | Diferença do horário previsto: '+e(round(delta,2))+' min (positivo = após previsto)'
  out+='</p>'
 if inside:out+='<p>Primeira amostra interna: '+e(localtime(inside[0]['recorded']))+' | Última: '+e(localtime(inside[-1]['recorded']))+'</p>'
 else:out+='<p>Nenhuma amostra interna no período.</p>'
 out+='<p>Entradas: '+e(sum(a=='Entrada observada' for t,a in events))+' | Saídas: '+e(sum(a=='Saída observada' for t,a in events))+'</p>'
 return out+''.join('<p>'+e(localtime(t))+' — '+e(a)+'</p>' for t,a in events)+'<p>Primeira amostra e retomada após lacuna não são transições. Intervalos superiores a 5 minutos ou sem avanço temporal excluídos. Não comprova execução física.</p>'

def audit(c,oid,actor,action):
 c.execute('INSERT INTO os_audit(order_id,actor,action,recorded) VALUES(?,?,?,?)',(oid,actor,action,now().isoformat()))
def os_details(c,o):
 events=c.execute('SELECT * FROM driver_order_events WHERE order_id=? ORDER BY id',(o['id'],)).fetchall()
 out='<h3>Execução declarada pelo motorista</h3>'
 for action,key,label in [('Iniciada','start','Início'),('Finalizada','finish','Término')]:
  event=next((r for r in events if r['action']==action),None)
  out+='<p>'+label+' efetivo: '+e(localtime(event['recorded']) if event else 'Não registrado')
  if event:
   try:
    planned=datetime.datetime.fromisoformat(o[key]).replace(tzinfo=datetime.timezone(datetime.timedelta(hours=-3)))
    delta=(datetime.datetime.fromisoformat(event['recorded'])-planned).total_seconds()/60
    out+=' | Diferença: '+e(round(delta,1))+' min (positivo = após previsto)'
   except (ValueError,TypeError): pass
  out+='</p>'
 out+='<h3>Observações e fotos</h3>'
 for r in c.execute('SELECT * FROM os_evidence WHERE order_id=? ORDER BY id',(o['id'],)):
  out+='<p>'+e(r['actor'])+' — '+e(localtime(r['recorded']))+': '+e(r['note'])+'</p>'
  if r['photo']: out+='<img alt="Foto declarada pelo motorista" style="max-width:100%;max-height:320px" src="data:image/jpeg;base64,'+base64.b64encode(r['photo']).decode()+'">'
 out+='<h3>Histórico</h3>'+''.join('<p>'+e(r['action'])+' — '+e(localtime(r['recorded']))+' (motorista)</p>' for r in events)
 out+=''.join('<p>'+e(r['actor'])+' — '+e(r['action'])+' — '+e(localtime(r['recorded']))+'</p>' for r in c.execute('SELECT * FROM os_audit WHERE order_id=? ORDER BY id',(o['id'],)))
 return out+'<p>Registros declaratórios de teste; não comprovam localização ou execução física. Histórico administrativo disponível a partir da 0.8.9.</p>'
def print_route(coords,segments,fence=None):
 # Independent vector diagram, no external tiles or JavaScript needed.
 lat0=sum(p[0] for p in coords)/len(coords); scale=max(0.01,math.cos(math.radians(lat0)))
 extent=list(coords)
 if fence:
  d=fence["radius"]/111195; extent += [[fence["lat"]-d,fence["lon"]-d/scale],[fence["lat"]+d,fence["lon"]+d/scale]]
 xy=[(p[1]*scale,-p[0]) for p in extent]; xmin=min(x for x,y in xy); ymin=min(y for x,y in xy)
 span=max((max(x for x,y in xy)-xmin)/620,(max(y for x,y in xy)-ymin)/210,1e-9)
 def project(p): return (350+(p[1]*scale-(xmin+max(x for x,y in xy))/2)/span,140+(-p[0]-(ymin+max(y for x,y in xy))/2)/span)
 svg='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 280" role="img" aria-label="Trajeto GPS esquemático"><rect x="1" y="1" width="698" height="278" fill="#fff" stroke="#bbc8d4"/>'
 if fence:
  x,y=project([fence["lat"],fence["lon"]]); r=fence["radius"]/111195/span; svg+=f'<circle cx="{x:.2f}" cy="{y:.2f}" r="{r:.2f}" fill="#fff1d6" stroke="#d97706" stroke-dasharray="5 3"/>'
 for a,b in segments:
  x,y=project(a); X,Y=project(b); svg+=f'<line x1="{x:.2f}" y1="{y:.2f}" x2="{X:.2f}" y2="{Y:.2f}" stroke="#2459a8" stroke-width="3"/>'
 for p in coords:
  x,y=project(p); svg+=f'<circle cx="{x:.2f}" cy="{y:.2f}" r="2" fill="#2459a8"/>'
 for p,color,r in [(coords[0],"#17664b",8),(coords[-1],"#b42318",5)]:
  x,y=project(p); svg+=f'<circle cx="{x:.2f}" cy="{y:.2f}" r="{r}" fill="none" stroke="{color}" stroke-width="3"/>'
 metres_per_px=span*111195
 target=100*metres_per_px
 unit=10**math.floor(math.log10(target)); bar=max(v*unit for v in (1,2,5,10) if v*unit<=target)
 length=bar/metres_per_px
 svg+=f'<path d="M25 250 v-6 h{length:.2f} v6" fill="none" stroke="#18324a" stroke-width="2"/><text x="25" y="266" font-size="12">{bar:g} m</text><path d="M665 45 V15 l-5 9 m5 -9 l5 9" fill="none" stroke="#18324a" stroke-width="2"/><text x="660" y="58" font-size="12">N</text>'
 return '<div class="print-route"><h4>Trajeto GPS — esquema vetorial</h4>'+svg+'</svg><p>Verde: primeira amostra | Vermelho: última amostra | Azul: intervalos válidos. Laranja: cerca vinculada, quando houver. Norte para cima. Sem mapa de ruas; linhas retas entre amostras.</p></div>'
def os_gps(c,o):
 events={r['action']:r['recorded'] for r in c.execute('SELECT action,recorded FROM driver_order_events WHERE order_id=?',(o['id'],))}
 out='<h3>GPS da OS — SIMULAÇÃO</h3>'
 if 'Iniciada' not in events: return out+'<p>Sem início declarado pelo motorista.</p>'
 start=events['Iniciada']; end=events.get('Finalizada',now().isoformat())
 pts=c.execute("SELECT * FROM positions WHERE vehicle=? AND client=? AND source='SIMULADO' AND julianday(recorded)>=julianday(?) AND julianday(recorded)<=julianday(?) ORDER BY julianday(recorded),id",(o['vehicle'],o['client'],start,end)).fetchall()
 out+='<p>Amostras: '+e(len(pts))+' | '+('Período encerrado' if 'Finalizada' in events else 'Período em andamento')+'</p>'
 if not pts: return out+'<p>Sem posições no período. Nenhuma localização inferida.</p>'
 pairs=[]; moving=stopped=0; segments=[]
 for a,b in zip(pts,pts[1:]):
  dt=(datetime.datetime.fromisoformat(b['recorded'])-datetime.datetime.fromisoformat(a['recorded'])).total_seconds()
  if 0<dt<=300:
   pairs.append((a,b)); segments.append([[a['lat'],a['lon']],[b['lat'],b['lon']]])
   if a['speed']>3: moving+=dt
   else: stopped+=dt
 for label,r in [('Primeira posição observada',pts[0]),('Última posição observada',pts[-1])]:
  out+='<p>'+label+': '+e(localtime(r['recorded']))+' | '+e(round(r['lat'],6))+', '+e(round(r['lon'],6))+'</p>'
 if pairs: out+='<p>Distância parcial: '+e(round(sum(distance(a,b) for a,b in pairs),3))+' km | Em movimento: '+e(round(moving/60,2))+' min | Parado: '+e(round(stopped/60,2))+' min | Intervalos excluídos: '+e(len(pts)-1-len(pairs))+'</p>'
 else: out+='<p>Sem intervalos válidos para estimar distância ou tempos.</p>'
 out+='<p>Estimativas por amostras simuladas; velocidade acima de 3 km/h indica movimento. Intervalos acima de 5 minutos ou sem avanço temporal excluídos. Tempo parado não comprova permanência no endereço do serviço.</p>'
 mid='osgps'+str(o['id']); coords=[[r['lat'],r['lon']] for r in pts]
 fence=c.execute('SELECT f.lat,f.lon,f.radius FROM os_fences l JOIN fences f ON f.id=l.fence WHERE l.order_id=? AND f.client=?',(o['id'],o['client'])).fetchone()
 out+=print_route(coords,segments,fence)
 out+='<div class="route-block"><h4>Mapa de ruas — SIMULAÇÃO</h4><p class="map-status">Carregando mapa de ruas...</p><div class="interactive-route" id="'+mid+'" style="height:280px;background:#eee"></div><p class="map-credit">© OpenStreetMap contributors — verde: início; vermelho: fim; laranja: cerca vinculada. Norte para cima. Linhas entre amostras válidas.</p></div>'
 script="""<script>(function(){const el=document.getElementById(MID);const article=el.closest('article');const status=el.parentElement.querySelector('.map-status');function fail(msg){article.classList.remove('map-ready');status.textContent=msg;}try{if(!window.L){fail('Biblioteca cartográfica indisponível. Esquema vetorial disponível.');return;}const p=POINTS,f=FENCE,segs=SEGMENTS;const m=L.map(el,{scrollWheelZoom:false}).setView(p[0],15);const bounds=L.latLngBounds(p);for(const seg of segs)L.polyline(seg,{color:'#2459a8'}).addTo(m);L.circleMarker(p[0],{color:'green',radius:8,fillOpacity:0}).addTo(m);L.circleMarker(p[p.length-1],{color:'red',radius:5,fillOpacity:0}).addTo(m);if(f){const circle=L.circle([f.lat,f.lon],{radius:f.radius,color:'#d97706',fillOpacity:0.15}).addTo(m);bounds.extend(circle.getBounds());}m.fitBounds(bounds,{maxZoom:16,padding:[20,20]});L.control.scale({imperial:false}).addTo(m);const north=L.control({position:'topright'});north.onAdd=function(){const d=L.DomUtil.create('div','north-marker');d.textContent='↑ N';return d;};north.addTo(m);const tiles=L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png',{maxZoom:19,attribution:'© OpenStreetMap contributors'});let failed=false;tiles.on('loading',function(){failed=false;article.classList.remove('map-ready');status.textContent='Carregando mapa de ruas...';});tiles.on('tileerror',function(){failed=true;fail('Mapa de ruas indisponível. Será usado o esquema vetorial.');});tiles.on('load',function(){if(!failed){article.classList.add('map-ready');status.textContent='Mapa carregado.';}});tiles.addTo(m);setTimeout(function(){if(!article.classList.contains('map-ready'))fail('Mapa não confirmado. Será usado o esquema vetorial.');},12000);}catch(err){fail('Falha cartográfica: '+err.message);}})();</script>"""
 out+=script.replace('MID',json.dumps(mid)).replace('POINTS',json.dumps(coords)).replace('FENCE',json.dumps(dict(fence) if fence else None)).replace('SEGMENTS',json.dumps(segments))

 return out
def driver_account(c,u):
 return c.execute('SELECT d.* FROM driver_accounts a JOIN drivers d ON d.id=a.driver_id WHERE a.user_id=?',(u['id'],)).fetchone()
def create_order(c,v,d):
 driver=c.execute('SELECT d.* FROM drivers d JOIN driver_permissions p ON p.driver=d.id WHERE d.id=? AND d.client=? AND d.active=1 AND p.vehicle=? AND p.ended IS NULL',(int(d['driver_id']),v['client'],v['id'])).fetchone()
 if not driver: return 'Motorista sem autorização vigente para este veículo.'
 a=datetime.datetime.fromisoformat(d['start']); b=datetime.datetime.fromisoformat(d['finish'])
 if a.tzinfo or b.tzinfo or a>=b: return 'Informe um término posterior ao início.'
 a,b=a.isoformat(timespec='minutes'),b.isoformat(timespec='minutes')
 conflict=c.execute("SELECT id FROM work_orders WHERE client=? AND status IN ('Aberta','Em execução') AND start<? AND finish>? AND (vehicle=? OR driver_id=? OR (driver_id IS NULL AND lower(trim(driver))=lower(trim(?))))",(v['client'],b,a,v['id'],driver['id'],driver['name'])).fetchone()
 if conflict: return 'Conflito de horário com OS '+str(conflict['id'])+'.'
 c.execute('INSERT INTO work_orders(client,vehicle,driver,driver_id,service,address,start,finish,created) VALUES(?,?,?,?,?,?,?,?,?)',(v['client'],v['id'],driver['name'],driver['id'],d['service'],d['address'],a,b,now().isoformat()))
 return 'OS criada com sucesso.'
def usage_start(c,v,code,operator,oid=None):
 result=identify(c,v,code,operator)
 if result!='Autorizado': return result
 d=c.execute("SELECT d.id,d.name FROM drivers d JOIN ibutton_assignments a ON a.driver=d.id AND a.ended IS NULL JOIN ibuttons b ON b.id=a.ibutton WHERE b.code=? AND d.client=?",(code,v['client'])).fetchone()
 if c.execute('SELECT 1 FROM usage_sessions WHERE ended IS NULL AND (vehicle=? OR driver=?)',(v['id'],d['id'])).fetchone(): return 'Já existe utilização aberta para este veículo ou motorista.'
 if oid:
  o=c.execute('SELECT * FROM work_orders WHERE id=? AND client=? AND vehicle=?',(oid,v['client'],v['id'])).fetchone()
  if not o or o['status'] not in ('Aberta','Em execução') or (o['driver_id']!=d['id'] if o['driver_id'] is not None else o['driver'].strip().casefold()!=d['name'].strip().casefold()): return 'OS incompatível com veículo, motorista ou situação.'
  c.execute("UPDATE work_orders SET status='Em execução' WHERE id=?",(oid,))
 c.execute('INSERT INTO usage_sessions(client,vehicle,driver,driver_name,code,started,opened_by,order_id) VALUES(?,?,?,?,?,?,?,?)',(v['client'],v['id'],d['id'],d['name'],code,now().isoformat(timespec='seconds'),operator,oid)); return 'Utilização iniciada' 
def identify(c,v,code,operator):
 b=c.execute("SELECT b.status,d.name,d.id AS driver,d.active FROM ibuttons b LEFT JOIN ibutton_assignments a ON a.ibutton=b.id AND a.ended IS NULL LEFT JOIN drivers d ON d.id=a.driver AND d.client=b.client WHERE b.code=? AND b.client=?",(code,v['client'])).fetchone()
 name=b['name'] if b and b['name'] else '—'
 if not b: result='Código desconhecido neste cliente'
 elif b['status']!='Em utilização' or not b['driver'] or not b['active']: result='iButton sem associação ativa'
 elif not c.execute('SELECT 1 FROM driver_permissions WHERE driver=? AND vehicle=? AND ended IS NULL',(b['driver'],v['id'])).fetchone(): result='Não autorizado'
 else: result='Autorizado'
 c.execute('INSERT INTO driver_events(client,vehicle,plate,code,driver_name,result,recorded,operator) VALUES(?,?,?,?,?,?,?,?)',(v['client'],v['id'],v['plate'],code,name,result,now().isoformat(),operator))
 return result
RX_PORT=int(os.environ.get('BAURUTRAC_RX_PORT','8790'))
class Receiver(socketserver.StreamRequestHandler):
 def handle(self):
  self.request.settimeout(5)
  try: raw=self.rfile.readline(4097)
  except OSError: return
  result='Rejeitado'; payload=raw[:4096].decode('utf-8','replace')
  with conn() as c:
   try:
    if len(raw)>4096 or not raw.endswith(b'\n'): raise ValueError()
    d=json.loads(payload); imei=d['imei']; lat,lon,speed=map(float,(d['lat'],d['lon'],d['speed']))
    if not isinstance(imei,str) or not (len(imei)==15 and imei.isdigit() and -90<=lat<=90 and -180<=lon<=180 and 0<=speed<=250): raise ValueError()
    t=c.execute('SELECT t.* FROM trackers t JOIN vehicles v ON v.id=t.vehicle AND v.client=t.client WHERE t.imei=?',(imei,)).fetchone()
    if not t: raise ValueError('IMEI sem vinculo')
    c.execute('INSERT INTO positions(tracker,vehicle,client,lat,lon,speed,recorded,source) VALUES(?,?,?,?,?,?,?,?)',(t['id'],t['vehicle'],t['client'],lat,lon,speed,now().isoformat(timespec='seconds'),'SIMULADO')); result='Aceito - teste'
   except (ValueError,KeyError,TypeError,OverflowError): pass
   c.execute('INSERT INTO receiver_log(recorded,payload,result) VALUES(?,?,?)',(now().isoformat(),payload,result))
  self.wfile.write((result+'\n').encode())
class RXServer(socketserver.ThreadingTCPServer):
 allow_reuse_address=True
 daemon_threads=True
 def server_bind(self): super().server_bind()
rx_state='Inativo'
def localtime(x):
 try: return datetime.datetime.fromisoformat(x).astimezone(datetime.timezone(datetime.timedelta(hours=-3))).strftime('%d/%m/%Y %H:%M:%S')
 except (ValueError,TypeError): return x
sessions={}
def distance(a,b):
 x,y=map(math.radians,(a['lat'],b['lat'])); d=y-x; l=math.radians(b['lon']-a['lon']); h=math.sin(d/2)**2+math.cos(x)*math.cos(y)*math.sin(l/2)**2; return 6371*2*math.asin(math.sqrt(min(1,h)))
def now(): return datetime.datetime.now(datetime.timezone.utc)

def situation_color(x):
 return {'Recente':'#166534','Concluída':'#166534','Concluídas':'#166534','Regular':'#166534','Em dia':'#166534','Atrasada':'#b91c1c','Atrasadas (subconjunto)':'#b91c1c','Vencido':'#b91c1c','Vencida':'#b91c1c','Crítica':'#b91c1c','Sem posição':'#475569','Aberta':'#92400e','Abertas':'#92400e','Próxima':'#92400e','Atenção':'#92400e','Alta':'#92400e','Em execução':'#7e22ce','Cancelada':'#475569','Canceladas':'#475569','Arquivado':'#475569','Histórico':'#475569'}.get(x,'#1d4ed8')
def situation_badge(x):
 return '<span class="situation" style="--state:'+situation_color(x)+'">'+e(x)+'</span>'
def e(x): return html.escape(str(x if x is not None else ''),quote=True)
css='body{margin:0;font:15px Arial;background:#eef2f6;color:#18324a}header{background:#102b45;color:white;padding:20px;font-size:23px}main{display:flex;min-height:85vh}nav{background:#193a57;padding:16px;width:170px}nav a{display:block;color:white;padding:12px;text-decoration:none}article{padding:22px;flex:1;min-width:0}input,select,button{padding:10px;margin:5px;border:1px solid #bbc8d4;border-radius:5px}button{background:#17664b;color:white;cursor:pointer}table{width:100%;background:white;border-collapse:collapse}td,th{padding:12px;border-bottom:1px solid #ddd;text-align:left}form{background:white;padding:12px;margin-bottom:15px}.stats{display:flex;gap:12px;flex-wrap:wrap}.stats div{background:white;padding:20px;flex:1}.map{background:#dce7dc;padding:35px;text-align:center;margin:15px 0}@media print{nav,button,form{display:none!important}article{padding:0}table{font-size:10px}td,th{padding:4px}}@media(max-width:650px){main{display:block}nav{width:auto;display:flex;overflow:auto}}'
css += '@media print{.doc-edit{display:none!important}}'
PORT=int(os.environ.get('BAURUTRAC_PORT','8788'))
BIND_HOST=(os.environ.get('BAURUTRAC_BIND_HOST') or os.environ.get('BAURUTRAC_LAN_IP') or '127.0.0.1').strip()
LAN_IP=BIND_HOST
TRUST_PROXY=os.environ.get('BAURUTRAC_TRUST_PROXY','1' if db_mod.is_postgres() else '0')=='1'
ALLOW_REMOTE_SETUP=os.environ.get('BAURUTRAC_ALLOW_REMOTE_SETUP','1' if db_mod.is_postgres() else '0')=='1'
RX_HOST=os.environ.get('BAURUTRAC_RX_HOST','127.0.0.1').strip()
if not os.environ.get('BAURUTRAC_BIND_HOST') and not TRUST_PROXY:
 _ip=ipaddress.IPv4Address(LAN_IP)
 if not (_ip.is_loopback or any(_ip in ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))): raise ValueError('Use IP privado da rede Wi-Fi')
def _extract_hosts(raw):
 items=[]
 for part in (raw or '').split(','):
  part=part.strip()
  if not part or part=='*': continue
  if '://' in part:
   netloc=urllib.parse.urlsplit(part).netloc
   if netloc: items.append(netloc)
  else:
   host=part.split('/')[0]
   if host: items.append(host)
 return items
_explicit_hosts=[]
for _env in ('BAURUTRAC_ALLOWED_HOSTS','BAURUTRAC_PUBLIC_URL','SERVICE_FQDN_APP_8788','SERVICE_URL_APP_8788','SERVICE_FQDN_APP','SERVICE_URL_APP','COOLIFY_FQDN','COOLIFY_URL'):
 _explicit_hosts.extend(_extract_hosts(os.environ.get(_env,'')))
ALLOWED_HOSTS={f'127.0.0.1:{PORT}',f'localhost:{PORT}',f'{LAN_IP}:{PORT}','127.0.0.1','localhost',*_explicit_hosts}
ALLOW_ANY_HOST=os.environ.get('BAURUTRAC_ALLOWED_HOSTS','').strip()=='*' or (TRUST_PROXY and not _explicit_hosts)
css += '.print-route{display:none}.os-report{max-width:900px;margin:auto;background:white}.os-report h3{border-bottom:1px solid #bbc8d4;padding-bottom:5px}.os-report p{margin:7px 0}.os-report img{break-inside:avoid}.os-report td{overflow-wrap:anywhere}@media print{ @page{size:A4;margin:12mm} body{background:white;color:#18324a}header{padding:6px 0;background:white;color:#18324a;font-size:14px}.os-report{font-size:11px;max-width:none}.os-report h1{font-size:20px}.os-report h2{font-size:15px}.os-report h3{font-size:13px;break-after:avoid}.os-report p{margin:4px 0}.interactive-route{display:none!important}.print-route{display:block;break-inside:avoid}.print-route svg{width:100%;height:auto}.os-report tr{break-inside:avoid}.os-report table{table-layout:fixed}.os-report td,.os-report th{overflow-wrap:anywhere;font-size:9px}}'
css += '@media screen and (max-width:800px){header{padding:14px;font-size:20px}main{display:block}nav{position:sticky;top:0;z-index:1000;width:auto;display:flex;overflow-x:auto;padding:4px;gap:3px}nav a{white-space:nowrap;padding:13px 10px}article{padding:12px}input,select,button{box-sizing:border-box;max-width:100%;font-size:16px;min-height:44px}form{padding:8px}table{display:block;overflow-x:auto;white-space:nowrap}td,th{padding:9px}.stats div{padding:10px;min-width:70px}#map{height:55vh!important}section{overflow:hidden}}'
css += '@media print{@page{size:A4 landscape;margin:12mm}body{background:white!important;color:#172b3d!important;font-size:10pt}main{display:block!important;min-height:0}article{padding:0!important;width:auto!important;overflow:visible!important}nav,button,form,a,.leaflet-control-container{display:none!important}header{border-bottom:2px solid #18324a;margin-bottom:10px;padding:5px 0!important}table{display:table!important;width:100%!important;white-space:normal!important;overflow:visible!important;border-collapse:collapse;table-layout:auto}thead{display:table-header-group!important}tbody{display:table-row-group}tr{break-inside:avoid;page-break-inside:avoid}th,td{padding:5px!important;overflow-wrap:anywhere;vertical-align:top}th{background:#e8eef4!important;color:#18324a!important;border-bottom:1px solid #18324a}h1,h2,h3,h4{break-after:avoid;page-break-after:avoid}h1{font-size:18pt}h2{font-size:14pt}h3{font-size:12pt}.stats{break-inside:avoid;gap:6px}.stats div{padding:8px;border:1px solid #bbc8d4}section{overflow:visible!important}img,svg{max-width:100%;break-inside:avoid}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}}'

css += """.os-report .os-meta{display:grid;grid-template-columns:1fr 1fr;gap:4px 16px;border:1px solid #bbc8d4;padding:10px}.os-report .os-meta p{margin:2px 0}.route-block{width:650px;max-width:100%;break-inside:avoid}.map-credit{font-size:9px}.os-report .interactive-route{width:100%}.os-report .signatures{margin-top:22px;break-inside:avoid}.os-report .issued{font-size:10px;color:#526579}.os-report img{object-fit:contain}@media print{@page os{size:A4 portrait;margin:10mm;@bottom-center{content:'GESTÃO DE FROTAS | Página ' counter(page) ' de ' counter(pages);font-size:9pt}}.os-report{page:os;width:190mm!important;font-size:10pt!important}.os-report h3{margin:8px 0 4px}.os-report p{margin:3px 0}.os-report .route-block{display:none}.os-report.map-ready .route-block{display:block}.os-report.map-ready .interactive-route{display:block!important;width:650px!important;height:280px!important;max-width:none!important}.os-report.map-ready .print-route{display:none!important}.os-report .print-route svg{max-height:190px}.os-report .leaflet-container img{max-width:none!important;max-height:none!important}.os-report .leaflet-container svg{max-width:none!important}.os-report .leaflet-container{overflow:hidden!important}.os-report img:not(.leaflet-tile){max-height:200px!important}.os-report .signatures{margin-top:18px}.os-report .os-meta{break-inside:avoid}}"""


# Stable print layout: never depend on asynchronous map tiles.
css += """@media print{@page{size:A4 landscape;margin:12mm;@bottom-center{content:'GESTÃO DE FROTAS | ' counter(page);font-size:9pt}}.os-report{box-sizing:border-box;width:100%!important;max-width:190mm!important;margin:0 auto!important}.os-report .route-block,.os-report.map-ready .route-block,.os-report .interactive-route{display:none!important}.os-report .print-route,.os-report.map-ready .print-route{display:block!important;break-inside:avoid}.os-report .print-route svg{display:block;width:100%!important;height:auto!important;max-height:68mm!important}.os-report .os-meta{grid-template-columns:1fr 1fr}.os-report .signatures{break-inside:avoid}table{font-size:9pt}thead{display:table-header-group!important}tr{break-inside:avoid!important}h3,h4{break-after:avoid!important}.stats{flex-wrap:wrap} .stats div{min-width:0} }"""
css += """.trip-form label,.request-page form label{display:block;margin:8px 0}.trip-form label[hidden]{display:none!important}.trip-form label select,.trip-form label input,.trip-form textarea{display:block;width:100%;box-sizing:border-box;margin:5px 0}.trip-form{max-width:540px}.trip-summary{border:1px solid #bbc8d4;padding:12px;margin:12px 0}.request-page section{overflow-wrap:anywhere}@media screen and (max-width:800px){.request-page form input:not([type=hidden]):not([type=checkbox]),.request-page form select,.request-page form textarea,.request-page form button{display:block;width:100%;margin:5px 0;box-sizing:border-box}.request-page table{white-space:normal}.trip-summary{padding:6px}}@media print{.trip-summary{break-inside:avoid}.request-page section h3{border-bottom:1px solid #bbc8d4;padding-bottom:5px}}"""

def print_table_headers(html):
 return re.sub(r"(<table(?:\s[^>]*)?>\s*)(<tr>\s*<th\b.*?</tr>)(.*?)(</table>)",r"\1<thead>\2</thead><tbody>\3</tbody>\4",html,flags=re.I|re.S)

css += """.locked-driver{padding:10px;background:#eef2f6;border-radius:5px;margin:4px 0 12px}.driver-page .inspection-form label,.driver-page .request-page form label{display:block;font-weight:600;margin:12px 0 4px}.driver-page .trip-form label[hidden]{display:none!important}.driver-page .inspection-form label select{display:block;margin:5px 0}.driver-page .inspection-form textarea,.driver-page .request-page textarea{display:block;box-sizing:border-box;width:100%;min-height:80px;margin:5px 0}@media screen and (max-width:800px){.driver-page{box-sizing:border-box;width:100%;max-width:100%;padding:12px}.driver-page form{box-sizing:border-box;width:100%;max-width:100%;padding:12px}.driver-page form input:not([type=hidden]):not([type=checkbox]),.driver-page form select,.driver-page form textarea,.driver-page form button{display:block;width:100%;max-width:100%;min-width:0;margin:5px 0 12px;box-sizing:border-box;font-size:16px;min-height:44px}.driver-page form label{display:block;overflow-wrap:anywhere}.driver-page .trip-form label[hidden]{display:none!important}.driver-page section{overflow-wrap:anywhere}.driver-page .trip-summary table{white-space:normal}}"""
css += """.portal{max-width:620px!important;margin:12px auto!important;background:#101e30!important;color:#fff;border-radius:16px;padding:16px!important;box-sizing:border-box}.portal-head h2{color:#fff;margin:4px 0}.portal-head small,.portal-test{color:#c5d4e4}.portal-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.portal-grid a{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;text-align:center;background:#20364e;color:white;text-decoration:none;border-radius:12px;padding:12px 6px;min-height:108px;overflow-wrap:anywhere}.portal-icon{font-size:30px;color:#5ed4ef}.portal-grid small{color:#c5d4e4}.portal-nav{display:flex;align-items:center;justify-content:space-between;margin:12px 0}.portal-nav a{color:#5ed4ef;padding:10px}.portal-nav form{width:auto!important;margin:0;padding:0!important;background:transparent}.portal-nav button{margin:0!important}.portal section,.portal .request-page,.portal .inspection-form{background:#fff;color:#18324a;border-radius:10px;padding:12px;box-sizing:border-box}.portal .portal-latest{background:#20364e;color:white;margin-top:12px}.portal form{color:#18324a}.portal .trip-summary{overflow-x:auto}.portal a:focus-visible,.portal button:focus-visible{outline:3px solid #5ed4ef}@media print{.portal{background:white!important;color:black!important}.portal-nav,.portal-grid{display:none!important}.portal-head h2,.portal-head small,.portal-test{color:black}}"""
os_document_css = """*{box-sizing:border-box}body{margin:0;background:#eef2f6;color:#18324a;font:14px Arial,sans-serif}article{max-width:850px;margin:20px auto;padding:24px;background:white}h1{font-size:22px;margin:8px 0}h2{font-size:17px;margin:8px 0}h3{font-size:14px;border-bottom:1px solid #bbc8d4;margin:12px 0 5px}h4{margin:8px 0}p{margin:5px 0;overflow-wrap:anywhere}.brand{font-weight:bold;border-bottom:2px solid #18324a;padding-bottom:6px}.issued,.map-credit{font-size:10px}.os-meta{display:grid;grid-template-columns:1fr 1fr;gap:2px 12px;border:1px solid #bbc8d4;padding:8px}.os-meta p{margin:2px 0}img{max-width:100%;max-height:240px;object-fit:contain}.print-route{display:none}.route-block{max-width:100%}table{width:100%;border-collapse:collapse}td,th{padding:5px;border-bottom:1px solid #bbc8d4;text-align:left}button{padding:10px;background:#17664b;color:white;border:0;cursor:pointer}.signatures{margin-top:24px}@page{size:A4 portrait;margin:12mm;@bottom-center{content:'GESTÃO DE FROTAS | Página ' counter(page) ' de ' counter(pages);font-size:9pt}}@media print{body{background:white;font-size:10pt}article{margin:0;padding:0;max-width:none}h1{font-size:18pt}h2{font-size:13pt}h3{font-size:11pt}h1,h2,h3,h4{break-after:avoid}p{margin:3px 0}.os-meta,.signatures,.print-route,img,tr{break-inside:avoid}thead{display:table-header-group}button,.route-block,a{display:none!important}.print-route{display:block;break-before:page}.print-route svg{display:block;width:100%;height:auto;max-height:85mm}img{max-height:65mm}*{print-color-adjust:exact;-webkit-print-color-adjust:exact}} .north-marker{background:white;padding:4px;font-weight:bold}.map-status{font-size:11px}.os-report:not(.map-ready) .print-route{display:block}.os-report:not(.map-ready) .print-route svg{width:100%;max-height:280px}@media print{.os-report.map-ready .print-route{display:none!important}.os-report.map-ready .route-block{display:block!important;break-before:page;break-inside:avoid}.os-report.map-ready .interactive-route{height:280px!important;overflow:hidden}.os-report.map-ready .map-status{display:none}.leaflet-container img{max-width:none!important;max-height:none!important}.leaflet-container svg{max-width:none!important}.leaflet-control-zoom{display:none!important}}"""
os_document_css += """.report-actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:12px 0}.report-actions a,.report-actions button{background:#1e40af;color:white;padding:10px 14px;border:0;border-radius:5px;text-decoration:none;font:inherit;cursor:pointer}.report-summary{border:1px solid #cbd5e1;border-radius:6px;padding:10px;margin:10px 0;break-inside:avoid}.report-state{display:inline-block;color:var(--state);border:1px solid var(--state);border-left:4px solid var(--state);padding:5px 9px;margin:5px 8px 0 0;font-weight:bold;border-radius:4px}.os-meta{break-inside:avoid}@media print{.report-actions{display:none!important}.report-summary{padding:5px;margin:5px 0}.report-state{padding:3px 6px}}"""

css += """.notice{background:white;color:#18324a;border-left:5px solid #2563eb;padding:16px;margin:12px 0;border-radius:8px}.notice.urgent{border-left-color:#b91c1c;background:#fff1f2}.notice.important{border-left-color:#d97706}.notice-filter{margin:12px 0}.notice-filter label{display:inline-block;margin:4px}@media print{.notice-form,.notice-filter{display:none!important}.notice{break-inside:avoid}}.notice-message{white-space:pre-wrap;overflow-wrap:anywhere}.notice-form label{display:block;font-weight:bold;margin:8px 0}.notice-form input,.notice-form select,.notice-form textarea{display:block;width:100%;max-width:680px;box-sizing:border-box;font:inherit;padding:12px;margin:6px 0}.notice-form button,.notice button{min-height:44px} @media print{.driver-page.portal{max-width:none!important;width:auto!important;margin:0!important;padding:0!important;background:white!important;color:black!important}.notice{break-inside:auto}.portal-nav{display:none!important}.notice-message{color:black}}"""
css += '@media screen{body{background:#f1f5f9}header{font-weight:700;letter-spacing:.5px}main>nav{flex:0 0 220px;box-sizing:border-box;background:#12304a;padding:12px;align-self:flex-start;position:sticky;top:0;max-height:100vh;overflow:auto}nav details{margin:6px 0}nav summary{color:#bcd3e7;font-size:12px;font-weight:bold;padding:10px 6px;cursor:pointer}nav a{padding:9px 10px;border-radius:6px;font-size:14px}nav a:hover,nav a[aria-current=page]{background:#285779;color:white}main>article{padding:24px}main>article>h2{font-size:26px}main>article>h3{margin-top:26px}main>article>form{border-radius:10px}main>article table{border-radius:8px}main>article th{background:#e2eaf3}main>article tr:nth-child(even){background:#f8fafc}.quick-links{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:12px 0 24px}.quick-links a{background:white;border:1px solid #cbd5e1;border-radius:10px;padding:15px;color:#174c82;text-decoration:none;font-weight:bold}.dash-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:12px 0}.dash-tile{display:block;background:white;border:1px solid #dbe3ec;border-left:5px solid var(--accent);border-radius:10px;padding:14px;color:#18324a;text-decoration:none;min-width:0;overflow-wrap:anywhere}.dash-tile strong{display:block;font-size:25px;color:var(--accent);margin:9px 0}.dash-tile small{display:block;color:#475569}.dash-tile:hover,.quick-links a:hover{box-shadow:0 3px 12px #12304a22}a:focus-visible,button:focus-visible,summary:focus-visible{outline:3px solid #2563eb;outline-offset:2px}button:hover{filter:brightness(1.12)}.dash-test{border-left:4px solid #a16207;background:#fff7df;padding:12px;border-radius:6px}.dash-filter-note{font-size:13px;color:#475569}}@media screen and (max-width:800px){main>nav{position:static;display:block;width:auto;max-height:none}nav details{display:inline-block;vertical-align:top;max-width:100%}main>article{padding:12px}.dash-stats{grid-template-columns:repeat(2,minmax(0,1fr))}.dash-tile strong{font-size:21px}}@media print{.quick-links,.dash-filter-note{display:none!important}.dash-stats{display:flex;flex-wrap:wrap;gap:5px}.dash-tile{display:block;flex:1;border:1px solid #bbb;padding:7px;text-decoration:none;color:#18324a;break-inside:avoid}.dash-tile strong{display:block;font-size:16px}.dash-tile small{display:none}}'
css += '.situation{font-weight:700}.order-card{background:white;border:1px solid #cbd5e1;border-radius:8px;margin:10px 0;padding:12px}.order-card summary{cursor:pointer;line-height:1.7}.detail-hint{color:#1d4ed8;font-size:12px;margin-left:10px}@media screen{nav summary{color:#f1f5f9;font-size:14px}}'

css += """.situation{display:inline-block;color:var(--state)!important;border:1px solid var(--state);border-radius:5px;padding:3px 7px;font-weight:700;line-height:1.3;background:white}.status-stat{border-left:4px solid var(--state);color:var(--state)}.status-stat h2{color:var(--state)}.report-nav{margin:0 0 12px}.report-nav a{display:inline-block;background:#e0ecff;color:#1745a0;border:1px solid #a9bfe5;border-radius:6px;padding:9px 13px;font-weight:bold;text-decoration:none}@media screen{main>article button{background:#174b83;color:white;font-weight:600;min-height:38px}main>article button:hover{background:#12365e}main>article button:disabled{opacity:.55;cursor:not-allowed}main>article a:focus-visible,main>article button:focus-visible{outline:3px solid #2563eb;outline-offset:3px}main>article table tbody tr:nth-child(even){background:#f4f7fb}main>article table tbody tr:hover{background:#e7effa}main>article th{background:#dce8f5;color:#18324a}main>article .dash-tile{border-left-width:5px}}@media print{.report-nav{display:none!important}.situation{padding:1px 3px;border:0;color:var(--state)!important} .status-stat{break-inside:avoid}thead{display:table-header-group!important}}"""

css += """.situation{background:color-mix(in srgb,var(--state) 13%,white);border-width:1px;font-weight:700}.os-stats .os-stat{padding:0;background:color-mix(in srgb,var(--state) 9%,white);min-width:110px}.os-stat a{display:block;padding:12px;color:var(--state);text-decoration:none}.os-stat a h2{margin:6px 0}.os-stat a[aria-current=true]{outline:2px solid var(--state);outline-offset:-2px}.os-stat a:hover,.os-stat a:focus-visible{background:color-mix(in srgb,var(--state) 18%,white)}.os-print-stat{display:none}.os-detail{font-weight:bold;white-space:nowrap}@media print{.os-print-stat{display:block;padding:8px}.os-stats .os-stat{padding:0} .os-detail{display:none!important}}"""


css += """.mobile-menu{display:none}.permission-note{padding:12px;border-left:4px solid #2563eb;background:#e8f1fc;border-radius:6px}.order-card{scroll-margin-top:65px}@media screen and (max-width:800px){main>nav{display:none;max-height:65vh;overflow:auto;padding:10px}main>nav.mobile-open{display:block}main>nav details{display:block}main>nav summary{font-size:15px}main>nav a{white-space:normal;min-height:44px;box-sizing:border-box}.mobile-menu{display:block;position:sticky;top:0;z-index:1001;background:#12304a;padding:6px 12px}.mobile-menu button{background:#285779;margin:0;width:100%;text-align:left}main>article{padding:12px;box-sizing:border-box}main>article>form[action='/orders'],main>article>form[action='/orders_dashboard']{display:grid;gap:8px}main>article>form[action='/orders'] input,main>article>form[action='/orders'] select,main>article>form[action='/orders'] button,main>article>form[action='/orders_dashboard'] input,main>article>form[action='/orders_dashboard'] select{width:100%;margin:0}main>article>form[action='/orders'] label,main>article>form[action='/orders_dashboard'] label{display:grid;gap:4px}.order-card section{padding:4px!important}.order-card form{display:grid;gap:8px}.order-card form select,.order-card form button{width:100%;margin:0}.order-card summary{overflow-wrap:anywhere}.institution{margin-left:0}}@media print{.mobile-menu{display:none!important}}"""
brand_css=""".institution{display:inline-flex;align-items:center;gap:8px;font-size:.65em;font-weight:600;margin-left:18px;vertical-align:middle;max-width:100%;overflow-wrap:anywhere}.institution img{width:auto;height:38px;max-width:100px;object-fit:contain}header,.brand{display:flex;align-items:center;flex-wrap:wrap;justify-content:space-between;gap:8px}@media print{.institution img{height:24px}.institution{font-size:10pt}}"""
css+=brand_css
os_document_css+=brand_css
# Restrictive overlay: never grants privileges absent in the previous role.
MODULES={
 'dashboard':('Painel gerencial (dados agregados)','dashboard'),
 'monitor':('Monitoramento','monitor history'),
 'alerts':('Alertas (dados agregados)','alerts central_alerts'),
 'orders':('Ordens de serviço','orders orders_dashboard print_order report_orders export_orders'),
 'reservations':('Reservas','reservations'),
 'drivers':('Motoristas e identificação','drivers ibuttons permissions identification usage'),
 'vehicles':('Veículos e rastreadores','vehicles trackers'),
 'fuel':('Abastecimento','fuel'),
 'maintenance':('Manutenção e disponibilidade','maintenance repairs availability inspections'),
 'docs':('Documentação','driver_docs vehicle_docs'),
 'reports':('Relatórios gerais','reports export_reports report_offline report_fences export_fences finance finance_xlsx'),
 'fences':('Cercas eletrônicas','fences'),
 'communication':('Comunicação (reservada à central)','conversations notices vehicle_requests')}
GET_MODULE={route:key for key,(_,routes) in MODULES.items() for route in routes.split()}
# Existing manager writes are limited to OS. All other central-only writes stay central-only.
MANAGER_POST={'/orders':('orders',2),'/order_status':('orders',3),'/fence_link':('orders',3)}
CENTRAL_GET={'driver_docs','vehicle_docs','conversations','notices','vehicle_requests','clients','users','driver_accounts','diagnostics','capture','vehicle_lab','lab_map','os_demo','fleet_demo','alert_demo','docs_demo','maintenance_demo','user_audit','user_permissions'}
if not db_mod.is_postgres():
 with conn() as c:
  c.execute('CREATE TABLE IF NOT EXISTS user_module_permissions(user_id INTEGER PRIMARY KEY REFERENCES users(id), data TEXT NOT NULL)')
 with conn() as c: finance.migrate(c)
_adm_user=(os.environ.get('BAURUTRAC_ADMIN_USER') or '').strip()
_adm_pass=os.environ.get('BAURUTRAC_ADMIN_PASSWORD') or ''
if _adm_user and _adm_pass:
 if len(_adm_pass)<10: raise ValueError('BAURUTRAC_ADMIN_PASSWORD deve ter no minimo 10 caracteres')
 with conn() as c:
  if not c.execute('SELECT 1 FROM users').fetchone():
   salt=secrets.token_hex(16); c.execute('INSERT INTO users(name,salt,hash) VALUES(?,?,?)',(_adm_user,salt,pw(_adm_pass,salt))); user_audit(c,'system',_adm_user,'Administrador inicial criado via ambiente')
def module_policy(c,u):
 r=c.execute('SELECT data FROM user_module_permissions WHERE user_id=?',(u['id'],)).fetchone()
 return json.loads(r['data']) if r else None
def allowed_page(policy,page):
 if page in CENTRAL_GET:return False
 if policy is None:return page in GET_MODULE
 key=GET_MODULE.get(page)
 if key in ('dashboard','alerts','reports'):
  # Aggregates may reveal information from other modules; require all underlying reads.
  if any(policy.get(k,0)<1 for k in MODULES if k not in ('communication','docs','dashboard','alerts','reports')):return False
 return bool(key and policy.get(key,0)>=1)
def manager_can_post(policy,path):
 if path=='/logout':return True
 required=MANAGER_POST.get(path)
 return bool(required and (policy is None or policy.get(required[0],0)>=required[1]))
def manager_view(body,policy):
 # All generated mutation forms use quoted action and method attributes.
 def form_filter(m):
  tag=m.group(1)
  method=re.search(r'\bmethod=["\']([^"\']+)',tag,re.I)
  action=re.search(r'\baction=["\']([^"\']+)',tag,re.I)
  if method and method.group(1).lower()=='post' and not manager_can_post(policy,action.group(1) if action else ''):return ''
  return m.group(0)
 body=re.sub(r'(<form\b[^>]*>).*?</form>',form_filter,body,flags=re.I|re.S)
 if not manager_can_post(policy,'/orders'):
  body=re.sub(r'<script>const f=document\.querySelector\(.*?</script>','',body,flags=re.S)
 return body
def permission_editor(c,uid):
 r=c.execute('SELECT u.* FROM users u WHERE u.id=? AND u.client IS NOT NULL AND NOT EXISTS(SELECT 1 FROM driver_accounts a WHERE a.user_id=u.id)',(uid,)).fetchone()
 if not r:return None
 policy=module_policy(c,r); body='<article><h2>Permissões individuais — '+e(r['name'])+'</h2><p>Restringe o perfil existente. Módulos exclusivos da central não são delegados. Painéis agregados exigem consulta aos módulos subjacentes.</p><form method="post" action="/user_permissions"><input type="hidden" name="id" value="'+str(uid)+'"><table><tr><th>Módulo</th><th>Permissão</th></tr>'
 for k,(label,_) in MODULES.items():
  if k in ('docs','communication'):continue
  levels=[(0,'Sem acesso'),(1,'Consultar')]+([(2,'Operar: criar OS'),(3,'Alterar: criar e atualizar OS')] if k=='orders' else [])
  current=policy.get(k,0) if policy is not None else (3 if k=='orders' else 1)
  body+='<tr><td>'+e(label)+'</td><td><select name="'+k+'">'+''.join('<option value="'+str(v)+'"'+(' selected' if v==current else '')+'>'+e(l)+'</option>' for v,l in levels)+'</select></td></tr>'
 return body+'</table><button>Salvar permissões</button></form><p><a href="/users">Voltar</a></p></article>'
def _cookie_token(header):
 m=re.search(r'(?:^|;\s*)bt=([^;]+)',header or '')
 return m.group(1) if m else ''
class H(http.server.BaseHTTPRequestHandler):
 def valid_host(self):
  host=self.headers.get('Host','')
  if host in ALLOWED_HOSTS: return True
  if ALLOW_ANY_HOST and re.fullmatch(r'[A-Za-z0-9.\-:\[\]]+',host): return True
  return False

 def send(self,s,code=200,cookie=None):
  institution=""
  with conn() as bc:
   bu=self.user(bc)
   if bu:
    bd=driver_account(bc,bu); cid=bd["client"] if bd else bu["client"]
    if cid is not None:institution=brand_for(bc,cid)
    elif not s.startswith('<article class="os-report">'):institution='<span class="institution">Administração central · 0.20.0</span>'
  self.send_response(code); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline' https://unpkg.com; script-src 'unsafe-inline' https://unpkg.com; img-src https://tile.openstreetmap.org https://*.tile.openstreetmap.org https://unpkg.com data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'");
  if cookie:self.send_header('Set-Cookie',cookie)
  self.end_headers(); standalone=s.startswith('<article class="os-report">'); self.wfile.write(('<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gestão de Frotas</title><style>'+ (os_document_css if standalone else css) +'</style><link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"><script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>'+('' if standalone else '<header>GESTÃO DE FROTAS'+institution+'</header>')+print_table_headers(s)+'</html>').encode())
 def user(self,c):
  token=_cookie_token(self.headers.get('Cookie',''))
  if not token: return None
  uid=sessions.get(token)
  if uid is None:
   sr=c.execute('SELECT user_id FROM user_sessions WHERE token=?',(token,)).fetchone()
   if sr: uid=sr['user_id']; sessions[token]=uid
  if uid is None: return None
  return c.execute('SELECT * FROM users WHERE id=? AND active=1',(uid,)).fetchone()
 def do_GET(self):
  if urllib.parse.urlsplit(self.path).path=='/health':
   try:
    with conn() as hc: hc.execute('SELECT 1').fetchone()
    payload=json.dumps({'status':'ok','db':'postgres' if db_mod.is_postgres() else 'sqlite'}).encode()
    self.send_response(200); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(payload))); self.end_headers(); self.wfile.write(payload)
   except Exception:
    payload=b'{"status":"error"}'
    self.send_response(503); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(payload))); self.end_headers(); self.wfile.write(payload)
   return
  if not self.valid_host():return self.send("Host invalido",403)
  with conn() as c:
   u=self.user(c); first=not c.execute('SELECT 1 FROM users').fetchone()
   if not u:return self.send('<article><h2>'+('Criar administrador inicial' if first else 'Entrar')+'</h2><form method="post" action="/login"><input name="name" placeholder="Usuario" required><input name="password" type="password" placeholder="Senha (min. 10 caracteres)" required><button>Continuar</button></form></article>')
   da=driver_account(c,u)
   if (da or u['client'] is not None) and urllib.parse.urlsplit(self.path).path in ('/users','/driver_accounts','/diagnostics','/capture','/vehicle_lab','/lab_map','/os_demo','/fleet_demo','/alert_demo','/docs_demo','/maintenance_demo','/clients','/user_audit'):return self.send('<article>Acesso não autorizado. <a href="/">Voltar</a></article>',403)
   if not da and u['client'] is None and urllib.parse.urlsplit(self.path).path=='/user_permissions':
    try: uid=int(urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('id',['0'])[0])
    except ValueError:return self.send('Usuário inválido',400)
    body=permission_editor(c,uid);return self.send(body or 'Usuário inválido',200 if body else 404)
   if not da and u['client'] is not None:
    policy=module_policy(c,u); requested=urllib.parse.urlsplit(self.path).path.strip('/') or 'dashboard'
    if requested=='dashboard' and policy is not None and not allowed_page(policy,requested):
     links=''.join('<p><a href="/'+routes.split()[0]+'">'+e(label)+'</a></p>' for k,(label,routes) in MODULES.items() if allowed_page(policy,routes.split()[0]))
     return self.send('<article><h2>Módulos autorizados</h2><p>Usuário: '+e(u['name'])+'</p>'+links+'<form method="post" action="/logout"><button>Sair</button></form></article>')
    if not allowed_page(policy,requested):return self.send('<article>Acesso não autorizado. <a href="/">Voltar</a></article>',403)
   if not da and urllib.parse.urlsplit(self.path).path in ('/finance','/finance_xlsx'):
    if u['client'] is not None and not allowed_page(module_policy(c,u),'finance'):return self.send('Acesso não autorizado',403)
    if urllib.parse.urlsplit(self.path).path=='/finance_xlsx':
     try: payload=finance.xlsx(c,u['client'],urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query))
     except (ValueError,AssertionError):return self.send('Filtro inválido',400)
     self.send_response(200);self.send_header('Content-Type','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');self.send_header('Content-Disposition','attachment; filename=BAURUTRAC_financeiro.xlsx');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(payload);return
   if da:
    if not da['active']: return self.send('<article>Conta inativa. <form method="post" action="/logout"><button>Sair</button></form></article>',403)
    q=urllib.parse.urlsplit(self.path); params=urllib.parse.parse_qs(q.query); page=q.path
    title={'/my_orders':'Minhas ordens de serviço','/vehicle_requests':'Solicitações e reservas','/inspections':'Checklist veicular'}.get(page,'Portal do Motorista')
    client=c.execute('SELECT name FROM clients WHERE id=?',(da['client'],)).fetchone()
    body='<article class="driver-page portal"><div class="portal-head"><h2>'+e(title)+'</h2><p>Olá, '+e(da['name'])+'!</p><small>'+e(client['name'] if client else '')+'</small></div><p class="portal-test">Ambiente de teste. Registros manuais não comprovam deslocamento.</p><div class="portal-nav"><a href="/">Início</a><form method="post" action="/logout"><button>Sair</button></form></div>'
    if page=='/conversations':return self.send(body+conversation_view(c,u,da)+'</article>')
    if page=='/notices':return self.send(body+'<p><a href="/conversations">Mensagens ao gestor</a></p>'+notice_view(c,u,da)+'</article>')
    if page=='/vehicle_requests':return self.send(body+request_view(c,u,da,params.get('view',[''])[0])+'</article>')
    if page=='/inspections':
     vv=c.execute('SELECT v.* FROM vehicles v JOIN driver_permissions p ON p.vehicle=v.id WHERE p.driver=? AND p.ended IS NULL AND v.client=?',(da['id'],da['client'])).fetchall(); form=inspection_form(c,vv,[da],da)
     if params.get('kind')==['retorno']:form=form.replace('<option>Retorno</option>','<option selected>Retorno</option>',1)
     return self.send(body+form+'</article>')
    if page!='/my_orders':return self.send(body+portal_home(c,da)+'</article>')
    for o in c.execute('SELECT o.*,v.plate FROM work_orders o JOIN vehicles v ON v.id=o.vehicle AND v.client=o.client WHERE o.driver_id=? AND o.client=? ORDER BY o.id DESC',(da['id'],da['client'])):
     events=c.execute('SELECT * FROM driver_order_events WHERE order_id=? ORDER BY id',(o['id'],)).fetchall(); actions={r['action'] for r in events}
     body+='<section style="background:white;padding:14px;margin:12px 0"><h3>OS '+str(o['id'])+' — '+e(o['status'])+'</h3>'+''.join('<p>'+e(k)+': '+e(planned_br(o[v]) if v in ('start','finish') else o[v])+'</p>' for k,v in [('Placa','plate'),('Serviço','service'),('Local','address'),('Início previsto','start'),('Término previsto','finish')])+''.join('<p>'+e(r['action'])+' — '+e(localtime(r['recorded']))+'</p>' for r in events)
     action=('Recebida' if 'Recebida' not in actions else 'Iniciada') if o['status']=='Aberta' else ('Finalizada' if 'Iniciada' in actions else '') if o['status']=='Em execução' else ''
     if action: body+='<form method="post" action="/driver_action"><input type="hidden" name="id" value="'+str(o['id'])+'"><button name="action" value="'+action+'">'+{'Recebida':'Confirmar recebimento','Iniciada':'Iniciar serviço','Finalizada':'Finalizar serviço'}[action]+'</button></form>'
     body+=os_details(c,o)
     if o['status'] in ('Aberta','Em execução'):
      body+='<form method="post" action="/driver_evidence"><input type="hidden" name="id" value="'+str(o['id'])+'"><textarea name="note" maxlength="2000" placeholder="Observações"></textarea><p>Foto opcional (JPEG convertido no celular)</p><input type="file" accept="image/*" class="osphoto"><input type="hidden" name="photo"><button>Salvar evidência</button><p class="photomsg"></p></form>'
     body+='</section>'
    body+="""<script>for(const f of document.querySelectorAll('form[action="/driver_evidence"]')){const file=f.querySelector('.osphoto'),btn=f.querySelector('button'),msg=f.querySelector('.photomsg');file.onchange=async()=>{f.elements.photo.value='';btn.disabled=true;try{if(file.files.length){const im=await createImageBitmap(file.files[0]);const cv=document.createElement('canvas'),scale=Math.min(1,1200/Math.max(im.width,im.height));cv.width=Math.max(1,Math.round(im.width*scale));cv.height=Math.max(1,Math.round(im.height*scale));cv.getContext('2d').drawImage(im,0,0,cv.width,cv.height);const data=cv.toDataURL('image/jpeg',0.7).split(',')[1];if(data.length>1400000)throw Error();f.elements.photo.value=data;msg.textContent='Foto pronta';}else msg.textContent='Sem foto';btn.disabled=false;}catch(e){msg.textContent='Foto inválida. Escolha outra ou remova a seleção.';}}}</script>"""
    return self.send(body+'</article>')
   admin=u['client'] is None; q=urllib.parse.urlsplit(self.path); page=q.path.strip('/') or 'dashboard'; clients=c.execute('SELECT * FROM clients'+('' if admin else ' WHERE id=?'),() if admin else (u['client'],)).fetchall(); ids=[r['id'] for r in clients]; opts=''.join(f'<option value="{r["id"]}">{e(r["name"])}</option>' for r in clients); sel='<select name="client" required>'+opts+'</select>'; vs=c.execute('SELECT v.*,c.name FROM vehicles v JOIN clients c ON c.id=v.client'+('' if admin else ' WHERE v.client=?'),() if admin else (u['client'],)).fetchall(); ts=c.execute('SELECT t.*,c.name,v.plate FROM trackers t JOIN clients c ON c.id=t.client LEFT JOIN vehicles v ON v.id=t.vehicle'+('' if admin else ' WHERE t.client=?'),() if admin else (u['client'],)).fetchall();
   def table(rows,keys):return '<table><tr>'+''.join('<th>'+e({'name':'Cliente','plate':'Placa','model':'Modelo','driver':'Motorista','service':'Serviço','address':'Endereço','start':'Início previsto','finish':'Término previsto','recorded':'Horário de Brasília','lat':'Latitude','lon':'Longitude','speed':'Velocidade (km/h)','source':'Fonte','client':'Cliente','chip':'Chip','imei':'IMEI'}.get(k,k))+'</th>' for k in keys)+'</tr>'+''.join('<tr>'+''.join('<td>'+(doc_badge(r[k]) if k=='Situação' and page in ('driver_docs','vehicle_docs') else situation_badge(r[k]) if k=='Situação' else situation_badge('Atrasada') if page=='orders_dashboard' and k=='Atrasada' and r[k]=='Sim' else '<a class="os-detail" href="/print_order?id='+e(r['OS'])+'&amp;'+e(urllib.parse.urlencode({k:urllib.parse.parse_qs(q.query).get(k,[''])[0] for k in ('client','vehicle','driver','from','to','status')}))+'">Abrir relatório</a>' if page=='orders_dashboard' and k=='Relatório' else e(localtime(r[k]) if k=='recorded' else planned_br(r[k]) if k in ('start','finish','Início previsto','Término previsto') else r[k]))+'</td>' for k in keys)+'</tr>' for r in rows)+'</table>'
   def form(fields):return '<form method="post" action="/'+page+'">'+fields+'<button>Salvar</button></form>' if admin else ''
   if page=='dashboard':
    f=urllib.parse.parse_qs(q.query); get=lambda k:f.get(k,[''])[0]; cf,vf,lo,hi=(get(k) for k in ('client','vehicle','from','to'))
    try:
     for d in (lo,hi):
      if d: datetime.date.fromisoformat(d)
     if lo and hi and lo>hi: raise ValueError()
    except ValueError:return self.send('Período inválido',400)
    visible=[v for v in vs if (not cf or str(v['client'])==cf) and (not vf or str(v['id'])==vf)]
    def options(rows,label,selected):return ''.join('<option value="'+e(r['id'])+'" '+('selected' if str(r['id'])==selected else '')+'>'+e(label(r))+'</option>' for r in rows)
    body='<p>AMBIENTE DE TESTE — posições simuladas não comprovam operação real.</p><form method="get"><select name="client"><option value="">Todos os clientes</option>'+options(clients,lambda r:r['name'],cf)+'</select><select name="vehicle"><option value="">Todos os veículos</option>'+options(vs,lambda r:r['name']+' — '+r['plate'],vf)+'</select><label>De <input type="date" name="from" value="'+e(lo)+'"></label><label>Até <input type="date" name="to" value="'+e(hi)+'"></label><button>Filtrar</button></form><p>Período: '+e(lo or 'Início dos registros')+' até '+e(hi or 'Sem limite')+'.</p>'
    def in_period(day):return (not lo or day>=lo) and (not hi or day<=hi)
    def money(cents):return 'R$ '+f'{cents/100:,.2f}'.translate(str.maketrans(',.','.,'))
    def stats(items):
     routes={'Clientes com veículos selecionados':'clients','Veículos':'vehicles','Rastreadores vinculados':'trackers','Utilizações abertas (registros)':'usage','Recente':'report_offline','Atrasada':'report_offline','Sem posição':'report_offline','Em dia':'maintenance','Próxima':'maintenance','Vencida':'maintenance','Sem odômetro':'maintenance','Arquivado':'maintenance','Combustível':'fuel','Manutenção':'repairs','Total registrado':'reports','Abastecimentos':'fuel','Litros':'fuel','Total':'orders_dashboard','Concluídas':'orders_dashboard','Abertas':'orders_dashboard','Em execução':'orders_dashboard','Canceladas':'orders_dashboard','Atrasadas (subconjunto)':'orders_dashboard','Conclusão':'orders_dashboard','Identificações irregulares no período':'identification'}
     colors={'Recente':'#166534','Em dia':'#166534','Concluídas':'#166534','Conclusão':'#166534','Próxima':'#a16207','Atrasada':'#b91c1c','Abertas':'#92400e','Em execução':'#7e22ce','Atrasadas (subconjunto)':'#b91c1c','Vencida':'#b91c1c','Identificações irregulares no período':'#b91c1c','Sem posição':'#64748b','Sem odômetro':'#64748b','Arquivado':'#64748b','Canceladas':'#64748b'}
     out=[]
     for k,v in items:
      color=colors.get(k,'#1d4ed8'); route=routes.get(k)
      if v==0 and color in ('#b91c1c','#c2410c','#a16207'):color='#64748b'
      if route=='report_offline':route+='?'+urllib.parse.urlencode(dict(client=cf,vehicle=vf,status=k))
      elif route=='orders_dashboard':route+='?'+urllib.parse.urlencode(dict(client=cf,vehicle=vf,**{'from':lo,'to':hi},status={'Concluídas':'Concluída','Abertas':'Aberta','Em execução':'Em execução','Canceladas':'Cancelada','Atrasadas (subconjunto)':'Atrasada'}.get(k,'')))
      label=e(k)+'<strong>'+e(v)+'</strong>'
      out.append(('<a class="dash-tile" style="--accent:'+color+'" href="/'+route+'">'+label+'<small>Abrir módulo ›</small></a>') if route else '<div class="dash-tile" style="--accent:'+color+'">'+label+'</div>')
     return '<div class="dash-stats">'+''.join(out)+'</div>'
    body=body.replace('<p>AMBIENTE DE TESTE','<p class="dash-test">AMBIENTE DE TESTE',1)
    quick=[('monitor','Monitoramento'),('orders','Ordens de serviço'),('central_alerts','Central de alertas'),('reservations','Reservas'),('maintenance','Manutenção'),('reports','Relatórios')]+([('conversations','Mensagens'),('notices','Comunicados')] if admin else [])
    body+='<h3>Acessos rápidos</h3><div class="quick-links">'+''.join('<a href="/'+k+'">'+e(v)+' ›</a>' for k,v in quick)+'</div><p class="dash-filter-note">Indicadores de comunicação e OS preservam os filtros aplicáveis; demais atalhos abrem o módulo completo.</p>' 
    fc=mc=liters=0; orders=[]; maint={}; comm={}; active=irregular=0; detail=[]; fuel_count=0
    for v in visible:
     vid=v['id']; cid=v['client']; vfuel=vm=0
     for r in c.execute('SELECT * FROM fuel WHERE vehicle=?',(vid,)):
      if in_period(r['day']):vfuel+=r['cents']; liters+=r['ml']; fuel_count+=1
     for r in c.execute('SELECT h.* FROM maint_history h JOIN maint_plans p ON p.id=h.plan WHERE p.vehicle=?',(vid,)):
      if in_period(r['done_date']):vm+=r['parts']+r['labor']
     for r in c.execute("SELECT * FROM repairs WHERE vehicle=? AND status='Concluída'",(vid,)):
      if in_period(r['done_date']):vm+=r['parts']+r['labor']
     fc+=vfuel; mc+=vm
     orders.extend(r for r in c.execute('SELECT * FROM work_orders WHERE vehicle=? AND client=?',(vid,cid)) if in_period(r['start'][:10]))
     odo=c.execute('SELECT km FROM maint_odometer WHERE vehicle=?',(vid,)).fetchone()
     for p in c.execute('SELECT * FROM maint_plans WHERE vehicle=?',(vid,)):
      status=maint_status(p,odo['km'] if odo else None,maint_today())[2]; maint[status]=maint.get(status,0)+1
     pos=c.execute('SELECT * FROM positions WHERE vehicle=? AND client=? ORDER BY julianday(recorded) DESC,id DESC LIMIT 1',(vid,cid)).fetchone(); rule=c.execute('SELECT offline FROM alert_rules WHERE client=?',(cid,)).fetchone(); limit=rule['offline'] if rule else 30
     status='Sem posição' if not pos else 'Atrasada' if (now()-datetime.datetime.fromisoformat(pos['recorded'])).total_seconds()>limit*60 else 'Recente'; comm[status]=comm.get(status,0)+1
     active+=c.execute('SELECT COUNT(*) FROM usage_sessions WHERE vehicle=? AND client=? AND ended IS NULL',(vid,cid)).fetchone()[0]
     irregular+=sum(in_period((datetime.datetime.fromisoformat(r['recorded'])-datetime.timedelta(hours=3)).date().isoformat()) for r in c.execute("SELECT recorded FROM driver_events WHERE vehicle=? AND client=? AND result!='Autorizado'",(vid,cid)))
     detail.append({'Cliente':v['name'],'Placa':v['plate'],'Combustível':money(vfuel),'Manutenção':money(vm),'Total':money(vfuel+vm),'Posição':status})
    body+='<h3>Visão atual — independente do período</h3>'+stats([('Clientes com veículos selecionados',len({v['client'] for v in visible})),('Veículos',len(visible)),('Rastreadores vinculados',sum(t['vehicle'] in {v['id'] for v in visible} for t in ts)),('Utilizações abertas (registros)',active)])+stats([(k,comm.get(k,0)) for k in ('Recente','Atrasada','Sem posição')])+ '<p>Comunicação baseada na última posição registrada, inclusive simulada; não indica disponibilidade mecânica.</p><h3>Planos de manutenção — situação atual</h3>'+stats([(k,maint.get(k,0)) for k in ('Em dia','Próxima','Vencida','Sem odômetro','Arquivado')])
    body+='<h3>Despesas registradas no período</h3>'+stats([('Combustível',money(fc)),('Manutenção',money(mc)),('Total registrado',money(fc+mc)),('Abastecimentos',fuel_count),('Litros',f'{liters/1000:.3f}'.replace('.',','))])+ '<p>Não representa o custo integral da frota.</p>'+table(detail,['Cliente','Placa','Combustível','Manutenção','Total','Posição'])
    done=sum(r['status']=='Concluída' for r in orders); late=sum(r['status'] in ('Aberta','Em execução') and r['finish']<datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=-3))).strftime('%Y-%m-%dT%H:%M') for r in orders)
    body+='<h3>Ordens de serviço — início previsto no período</h3>'+stats([('Total',len(orders)),('Concluídas',done),('Abertas',sum(r['status']=='Aberta' for r in orders)),('Em execução',sum(r['status']=='Em execução' for r in orders)),('Canceladas',sum(r['status']=='Cancelada' for r in orders)),('Atrasadas (subconjunto)',late),('Conclusão',f'{100*done/len(orders):.1f}%'.replace('.',',') if orders else 'Sem dados')])+stats([('Identificações irregulares no período',irregular)])+'<p>Conclusão inclui canceladas no denominador. Identificações e utilizações podem ser simuladas.</p><p><a href="/alerts">Alertas</a> | <a href="/fences">Cercas eletrônicas</a> | <a href="/permissions">Autorizações</a> | <a href="/orders_dashboard">Painel de OS</a></p><button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='clients':
    body=(form('<input name="name" placeholder="Nome da empresa" required>') if admin else '')+table(clients,['id','name'])
    if admin:
     body+='<h3>Identidade institucional por cliente</h3><p>Use somente brasão ou logotipo autorizado. PNG até 500 KB. Sem imagem, será exibido o nome institucional.</p>'
     for r in clients:
      b=c.execute('SELECT * FROM client_branding WHERE client=?',(r['id'],)).fetchone()
      body+='<section>'+brand_for(c,r['id'])+'<form method="post" action="/client_branding"><input type="hidden" name="client" value="'+e(r['id'])+'"><label>Nome institucional <input name="label" maxlength="120" value="'+e(b['label'] if b else r['name'])+'"></label><label>Logotipo PNG <input type="file" accept="image/png" class="brandfile"></label><input type="hidden" name="logo"><label><input type="checkbox" name="remove" value="1">Remover logotipo</label><button>Salvar identidade</button></form></section>'
     body+="""<script>for(const f of document.querySelectorAll('form[action="/client_branding"]')){const i=f.querySelector('.brandfile'),b=f.querySelector('button');i.onchange=()=>{f.elements.logo.value='';b.disabled=true;const x=i.files[0];if(!x){b.disabled=false;return}if(x.type!=='image/png'||x.size>500000){alert('Selecione PNG de até 500 KB');return}const r=new FileReader();r.onload=()=>{f.elements.logo.value=r.result.split(',')[1];b.disabled=false};r.readAsDataURL(x)}} </script>"""
   elif page=='vehicles':body=form(sel+'<input name="plate" placeholder="Placa" required><input name="model" placeholder="Modelo" required>')+table(vs,['name','plate','model'])
   elif page=='finance':
    try: body=finance.render(c,u['client'],urllib.parse.parse_qs(q.query),admin)
    except (ValueError,AssertionError):return self.send('Filtro inválido',400)
   elif page=='fuel':
    f=urllib.parse.parse_qs(q.query); vf=f.get('vehicle',[''])[0]; lo=f.get('from',[''])[0]; hi=f.get('to',[''])[0]
    if lo and hi and lo>hi:return self.send('Período inválido',400)
    vo=''.join(f'<option value="{v["id"]}" '+('selected' if str(v['id'])==vf else '')+'>'+e(v['name'])+' — '+e(v['plate'])+'</option>' for v in vs)
    body='<p>Registros manuais. Consumo calculado entre dois tanques cheios, incluindo abastecimentos parciais intermediários. O primeiro tanque cheio é a referência; mistura de combustíveis não gera km/l. Custo/km considera os abastecimentos do intervalo.</p>'
    if admin:
     drivers=''.join(f'<option data-client="{d["client"]}" value="{d["id"]}">{e(d["name"])}</option>' for d in c.execute('SELECT * FROM drivers WHERE active=1 ORDER BY name'))
     vehicles=''.join(f'<option data-client="{v["client"]}" value="{v["id"]}">{e(v["name"])} — {e(v["plate"])}</option>' for v in vs)
     body+='<form method="post" action="/fuel_add"><select name="vehicle" required>'+vehicles+'</select><select name="driver" required>'+drivers+'</select><label>Data <input type="date" name="day" required value="'+str(maint_today())+'"></label><input name="km" type="number" min="0" max="10000000" placeholder="Odômetro km" required><select name="kind">'+''.join('<option>'+e(k)+'</option>' for k in FUEL_TYPES)+'</select><label>Litros <input name="liters" type="number" min="0.001" step="0.001" required></label><label>R$/litro <input name="unit" type="number" min="0.001" step="0.001" required></label><label><input type="checkbox" name="full" value="1">Tanque cheio</label><button>Registrar abastecimento</button></form>'
     body+="""<script>{const f=document.querySelector('form[action="/fuel_add"]'),v=f.elements.vehicle,d=f.elements.driver,opts=Array.from(d.options);function refresh(){d.replaceChildren(new Option('Selecione motorista',''));for(const o of opts)if(o.dataset.client===v.selectedOptions[0]?.dataset.client)d.append(o.cloneNode(true));}v.addEventListener('change',refresh);refresh();}</script>"""
    body+='<form method="get"><select name="vehicle"><option value="">Todos os veículos</option>'+vo+'</select><label>De <input type="date" name="from" value="'+e(lo)+'"></label><label>Até <input type="date" name="to" value="'+e(hi)+'"></label><button>Filtrar</button></form>'
    result=[]; total=volume=0
    for v in vs:
     if vf and vf!=str(v['id']):continue
     rows=c.execute('SELECT * FROM fuel WHERE vehicle=? ORDER BY day,id',(v['id'],)).fetchall(); metrics=fuel_metrics(rows)
     for r in rows:
      if (lo and r['day']<lo) or (hi and r['day']>hi):continue
      total+=r['cents']; volume+=r['ml']; m=metrics.get(r['id']); result.append({'Cliente':v['name'],'Placa':v['plate'],'Motorista':r['driver_name'],'Data':r['day'],'Km':r['km'],'Combustível':r['kind'],'Litros':f'{r["ml"]/1000:.3f}','R$/litro':f'{r["unit_mills"]/1000:.3f}','Total R$':f'{r["cents"]/100:.2f}','Cheio':'Sim' if r['full'] else 'Não','Km intervalo':m[0] if m else '—','km/l':f'{m[1]:.2f}' if m and m[1] is not None else '—','R$/km':f'{m[2]:.3f}' if m else '—','Operador':r['actor']})
    body+='<div class="stats"><div>Abastecimentos<h3>'+str(len(result))+'</h3></div><div>Litros<h3>'+f'{volume/1000:.3f}'+'</h3></div><div>Total R$<h3>'+f'{total/100:.2f}'+'</h3></div></div><p>Intervalos encerrados no período podem começar antes do filtro.</p>'+table(result,['Cliente','Placa','Motorista','Data','Km','Combustível','Litros','R$/litro','Total R$','Cheio','Km intervalo','km/l','R$/km','Operador'])+'<button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='maintenance':
    today=maint_today(); vehicle_filter=urllib.parse.parse_qs(q.query).get('vehicle',[''])[0]; vo=''.join(f'<option value="{v["id"]}"'+(' selected' if str(v['id'])==vehicle_filter else '')+f'>{e(v["name"])} — {e(v["plate"])}</option>' for v in vs)
    visible=[v for v in vs if not vehicle_filter or str(v['id'])==vehicle_filter]
    body='<p>Odômetro manual. Alertas calculados ao abrir a página: vencida ao atingir qualquer limite; próxima até 500 km ou 30 dias. Não utiliza GPS simulado.</p><form method="get"><select name="vehicle"><option value="">Todos os veículos</option>'+vo+'</select><button>Filtrar</button></form>'
    if admin:
     body+='<h3>Atualizar odômetro</h3><form method="post" action="/maint_odo"><select name="vehicle" required>'+vo+'</select><input name="km" type="number" min="0" max="10000000" placeholder="Odômetro km" required><button>Registrar</button></form><h3>Novo plano</h3><form method="post" action="/maint_plan"><select name="vehicle" required>'+vo+'</select><input name="service" placeholder="Serviço" required maxlength="150"><label>Intervalo km <input name="ik" type="number" min="0" max="1000000" value="0" required></label><label>Intervalo dias <input name="idays" type="number" min="0" max="3650" value="0" required></label><label>Km base <input name="base_km" type="number" min="0" max="10000000" required></label><label>Data base <input name="base_date" type="date" required value="'+str(today)+'"></label><button>Criar plano</button></form><p>Zero desativa um critério; pelo menos um deve ser positivo.</p>'
    msg=urllib.parse.parse_qs(q.query).get('msg',[''])[0]
    if msg:body+='<p role="status">'+e(msg)+'</p>'
    counts={}; details=''; hist=''; total=0
    for v in visible:
     od=c.execute('SELECT * FROM maint_odometer WHERE vehicle=?',(v['id'],)).fetchone(); km=od['km'] if od else None
     details+='<h3>'+e(v['name'])+' — '+e(v['plate'])+' | Odômetro: '+e(km if km is not None else 'Não informado')+' km</h3>'
     for pl in c.execute('SELECT * FROM maint_plans WHERE vehicle=? ORDER BY id',(v['id'],)):
      dk,dd,st=maint_status(pl,km,today); counts[st]=counts.get(st,0)+1
      details+='<section><p><b>'+e(pl['service'])+' — '+e(st)+'</b> | Próximo km: '+e(dk if dk is not None else '—')+' | Próxima data: '+e(dd or '—')+'</p>'
      if admin and pl['active']:
       details+='<form method="post" action="/maint_done"><input type="hidden" name="id" value="'+str(pl['id'])+'"><label>Data <input type="date" name="date" required value="'+str(today)+'"></label><input type="number" name="km" min="0" max="10000000" placeholder="Km realizado" required><input name="supplier" placeholder="Fornecedor" required maxlength="150"><label>Peças R$ <input name="parts" type="number" min="0" step="0.01" value="0" required></label><label>Mão de obra R$ <input name="labor" type="number" min="0" step="0.01" value="0" required></label><input name="note" placeholder="Observações" maxlength="500"><button>Registrar manutenção</button></form><form method="post" action="/maint_archive"><input type="hidden" name="id" value="'+str(pl['id'])+'"><button>Arquivar plano</button></form>'
      details+='</section>'
      for h in c.execute('SELECT * FROM maint_history WHERE plan=? ORDER BY done_date DESC,id DESC',(pl['id'],)):
       cost=h['parts']+h['labor']; total+=cost; hist+='<tr>'+''.join('<td>'+e(x)+'</td>' for x in (v['plate'],pl['service'],h['done_date'],h['km'],h['supplier'],f'{h["parts"]/100:.2f}',f'{h["labor"]/100:.2f}',f'{cost/100:.2f}',h['note'],h['actor']))+'</tr>'
    odo_hist=[]
    for v in visible:
     for h in c.execute('SELECT * FROM maint_odo_audit WHERE vehicle=? ORDER BY id DESC',(v['id'],)):
      odo_hist.append({'Placa':v['plate'],'Anterior':h['previous_km'] if h['previous_km'] is not None else '—','Atual':h['km'],'recorded':h['recorded'],'Operador':h['actor']})
    details+='<h3>Histórico de odômetro (a partir da revisão 0.19.1)</h3>'+table(odo_hist,['Placa','Anterior','Atual','recorded','Operador'])
    body+='<div class="stats">'+''.join('<div>'+e(k)+'<h3>'+str(counts.get(k,0))+'</h3></div>' for k in ('Em dia','Próxima','Vencida','Sem odômetro','Arquivado'))+'</div>'+details+'<h3>Histórico de manutenção — custo total R$ '+f'{total/100:.2f}'+'</h3><table><thead><tr>'+''.join('<th>'+x+'</th>' for x in ('Placa','Serviço','Data','Km','Fornecedor','Peças R$','Mão de obra R$','Total R$','Observação','Operador'))+'</tr></thead><tbody>'+hist+'</tbody></table><button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='trackers':body=form(sel+'<input name="imei" placeholder="IMEI (15 digitos)" required><input name="chip" placeholder="ICCID / chip"><select name="vehicle"><option value="">Sem veiculo</option>'+''.join(f'<option value="{v["id"]}">{e(v["plate"])}</option>' for v in vs)+'</select>')+table(ts,['name','imei','chip','plate'])
   elif page=='users' and admin:
    body=form(sel+'<input name="name" placeholder="Usuário" required><input name="password" type="password" minlength="10" placeholder="Senha" required>')+'<p>Perfis existentes: administração central, gestor do cliente e motorista. Alterações de senha ou situação encerram as sessões da conta.</p><table><tr><th>ID</th><th>Usuário</th><th>Cliente</th><th>Perfil</th><th>Situação</th><th>Ações</th></tr>'
    for r in c.execute('SELECT u.*,cl.name cliente,a.driver_id FROM users u LEFT JOIN clients cl ON cl.id=u.client LEFT JOIN driver_accounts a ON a.user_id=u.id ORDER BY u.id'):
     profile='Motorista' if r['driver_id'] else 'Administração central' if r['client'] is None else 'Gestor do cliente'
     actions='Conta central protegida' if r['client'] is None else '<form method="post" action="/user_manage"><input type="hidden" name="id" value="'+str(r['id'])+'"><input type="password" name="password" minlength="10" placeholder="Nova senha"><button name="action" value="reset">Redefinir senha</button><button name="action" value="'+('disable' if r['active'] else 'enable')+'">'+('Desativar' if r['active'] else 'Ativar')+'</button></form>'
     if r['client'] is not None and not r['driver_id']:actions+='<p><a href="/user_permissions?id='+str(r['id'])+'">Permissões individuais</a></p>'
     body+='<tr>'+''.join('<td>'+e(x)+'</td>' for x in (r['id'],r['name'],r['cliente'] or 'Central',profile,'Ativo' if r['active'] else 'Inativo'))+'<td>'+actions+'</td></tr>'
    body+='</table><h3>Histórico administrativo e acessos</h3>'+table(c.execute('SELECT recorded,actor,target,action FROM user_audit ORDER BY id DESC LIMIT 200').fetchall(),['recorded','actor','target','action'])
   elif page=='driver_accounts' and admin:
    body='<p>Crie uma conta individual de teste por motorista.</p><form method="post" action="/driver_accounts"><select name="driver" required>'+''.join('<option value="'+str(r['id'])+'">'+e(r['client_name'])+' — '+e(r['name'])+'</option>' for r in c.execute('SELECT d.*,c.name client_name FROM drivers d JOIN clients c ON c.id=d.client WHERE d.active=1 AND NOT EXISTS(SELECT 1 FROM driver_accounts a WHERE a.driver_id=d.id)'))+'</select><input name="name" placeholder="Usuário" required><input name="password" type="password" minlength="10" placeholder="Senha de teste" required><button>Criar conta</button></form>'+table(c.execute('SELECT u.name,d.name driver FROM driver_accounts a JOIN users u ON u.id=a.user_id JOIN drivers d ON d.id=a.driver_id').fetchall(),['name','driver'])
   elif page in ('report_fences','export_fences'):
    filters=urllib.parse.parse_qs(q.query); vf=filters.get('vehicle',[''])[0]; ff=filters.get('fence',[''])[0]
    start=filters.get('start',[''])[0]; end=filters.get('end',[''])[0]
    tz=datetime.timezone(datetime.timedelta(hours=-3))
    try:
     lo=datetime.datetime.fromisoformat(start).replace(tzinfo=tz).astimezone(datetime.timezone.utc) if start else None
     hi=datetime.datetime.fromisoformat(end).replace(tzinfo=tz).astimezone(datetime.timezone.utc)+datetime.timedelta(minutes=1)-datetime.timedelta(microseconds=1) if end else None
     if lo and hi and lo>hi:raise ValueError()
    except ValueError:return self.send('Período inválido',400)
    fs=c.execute('SELECT f.*,cl.name client_name FROM fences f JOIN clients cl ON cl.id=f.client'+('' if admin else ' WHERE f.client=?'),() if admin else (u['client'],)).fetchall()
    def options(rows,key,label,selected):return ''.join('<option value="'+e(r[key])+'" '+('selected' if str(r[key])==selected else '')+'>'+e(label(r))+'</option>' for r in rows)
    body='<p>SIMULAÇÃO — histórico no período selecionado (em branco: desde o cadastro). Primeira amostra e retomada após lacuna não contam como entrada ou saída. Permanência estimada somente entre amostras internas consecutivas até 5 minutos. Não comprova presença contínua.</p><form method="get"><label>De <input type="datetime-local" name="start" value="'+e(start)+'"></label><label>Até <input type="datetime-local" name="end" value="'+e(end)+'"></label><select name="vehicle"><option value="">Todos os veículos</option>'+options(vs,'id',lambda v:v['plate'],vf)+'</select><select name="fence"><option value="">Todas as cercas</option>'+options(fs,'id',lambda f:f['client_name']+' — '+f['name']+' #'+str(f['id'])+(' (arquivada)' if f['archived'] else ''),ff)+'</select><button>Filtrar</button></form>'
    summary=[]; history=[]
    for f in fs:
     if ff and ff!=str(f['id']):continue
     for v in vs:
      if v['client']!=f['client'] or (vf and vf!=str(v['id'])):continue
      pts,events,dwell=fence_samples(c,f,v['id'],lo.isoformat() if lo else None,hi.isoformat() if hi else None)
      base={'Cliente':f['client_name'],'Cerca':f['name']+' #'+str(f['id']),'Placa':v['plate']}
      summary.append(dict(base,**{'Entradas':sum(a=='Entrada observada' for t,a in events),'Saídas':sum(a=='Saída observada' for t,a in events),'Permanência (min)':round(dwell/60,2),'Último estado':('Dentro' if distance(f,pts[-1])*1000<=f['radius'] else 'Fora') if pts else 'Sem amostras'}))
      history.extend((t,dict(base,**{'Horário':localtime(t),'Evento':a})) for t,a in events)
    if page=='export_fences':
     out=io.StringIO(); w=csv.writer(out,delimiter=';')
     keys=['Cliente','Cerca','Placa','Entradas','Saídas','Permanência (min)','Último estado']
     def safe(x):return "'"+x if isinstance(x,str) and x.lstrip().startswith(('=','+','-','@')) else str(x).replace('.',',') if isinstance(x,float) else x
     w.writerow(['SIMULAÇÃO — permanência estimada','De (Brasília)',start,'Até (Brasília)',end]); w.writerow(keys)
     for r in summary:w.writerow([safe(r[k]) for k in keys])
     w.writerow([]); keys=['Cliente','Cerca','Placa','Horário','Evento']; w.writerow(keys)
     for t,r in sorted(history,key=lambda x:x[0],reverse=True):w.writerow([safe(r[k]) for k in keys])
     self.send_response(200);self.send_header('Content-Type','text/csv; charset=utf-8');self.send_header('Content-Disposition','attachment; filename="GESTAO_DE_FROTAS_cercas.csv"');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(out.getvalue().encode('utf-8-sig'));return
    body+='<p><a href="/export_fences?'+e(urllib.parse.urlencode(dict(start=start,end=end,vehicle=vf,fence=ff)))+'">Exportar CSV para Excel</a></p>'
    body+=table(summary,['Cliente','Cerca','Placa','Entradas','Saídas','Permanência (min)','Último estado'])+'<h3>Histórico de eventos (até 500 recentes)</h3>'+table([r for t,r in sorted(history,key=lambda x:x[0],reverse=True)[:500]],['Cliente','Cerca','Placa','Horário','Evento'])+'<button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='fences':
    fs=c.execute('SELECT f.*,c.name client_name FROM fences f JOIN clients c ON c.id=f.client'+('' if admin else ' WHERE f.client=?'),() if admin else (u['client'],)).fetchall()
    body='<p>SIMULAÇÃO — cercas circulares. Eventos inferidos por amostras; não comprovam presença contínua.</p><p><a href="/report_fences">Relatório de permanência e visitas</a></p>'
    if admin:body+=form(sel+'<input name="name" placeholder="Nome da cerca" required maxlength="150"><input name="lat" type="number" step="any" value="-22.3145" required><input name="lon" type="number" step="any" value="-49.0587" required><input name="radius" type="number" min="10" max="10000" value="150" required> Raio (m)')
    body+='<div id="fmap" style="height:350px">Mapa requer internet.</div><script>if(window.L){const m=L.map("fmap").setView([-22.3145,-49.0587],13);L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png",{attribution:"© OpenStreetMap"}).addTo(m);const b=[];for(const f of '+json.dumps([dict(f) for f in fs]).replace('<','\\u003c')+'){const x=L.circle([f.lat,f.lon],{radius:f.radius}).addTo(m);const n=document.createElement("span");n.textContent=f.name;x.bindPopup(n);b.push(x.getBounds());}if(b.length)m.fitBounds(b.reduce((a,x)=>a.extend(x)),{maxZoom:16});}</script>'
    for f in fs:
     body+='<h3>'+e(f['client_name'])+' — '+e(f['name'])+' ('+e(f['radius'])+' m) — '+('Arquivada' if f['archived'] else 'Ativa')+'</h3>'
     if admin and not f['archived']:
      body+='<form method="post" action="/fence_archive"><input type="hidden" name="id" value="'+e(f['id'])+'"><button>Arquivar cerca (preservar histórico)</button></form><form method="post" action="/fence_revision"><input type="hidden" name="id" value="'+e(f['id'])+'">Nova revisão: <input name="name" required value="'+e(f['name'])+'"><input name="lat" type="number" step="any" required value="'+e(f['lat'])+'"><input name="lon" type="number" step="any" required value="'+e(f['lon'])+'"><input name="radius" type="number" required value="'+e(f['radius'])+'"><button>Salvar nova revisão e arquivar anterior</button></form>'
     for v in vs:
      if v['client']!=f['client']:continue
      pts,events,dwell=fence_samples(c,f,v['id']); body+='<p><b>'+e(v['plate'])+'</b> | '+('Última amostra: '+e(localtime(pts[-1]['recorded']))+' — '+('Dentro' if distance(f,pts[-1])*1000<=f['radius'] else 'Fora') if pts else 'Sem amostras')+' | Permanência estimada: '+e(round(dwell/60,2))+' min</p>'
      body+=table([{'Horário':localtime(t),'Evento':a} for t,a in events[-20:]],['Horário','Evento']) if events else ''
      if admin and not f['archived'] and any(t['vehicle']==v['id'] and t['client']==f['client'] for t in ts):body+='<form method="post" action="/fence_test"><input type="hidden" name="fence" value="'+e(f['id'])+'"><input type="hidden" name="vehicle" value="'+e(v['id'])+'"><button name="state" value="inside">Simular dentro</button><button name="state" value="outside">Simular fora</button></form>'
   elif page=='monitor':
    scope='' if admin else ' AND p.client=?'; args=() if admin else (u['client'],)
    rows=c.execute('SELECT p.*,v.plate FROM positions p JOIN vehicles v ON v.id=p.vehicle WHERE 1=1'+scope+' ORDER BY p.id DESC LIMIT 500',args).fetchall()
    latest={}
    for r in rows: latest.setdefault(r['vehicle'],dict(r))
    points=list(latest.values()) if page=='monitor' else [dict(r) for r in rows]
    payload=json.dumps(points,ensure_ascii=True).replace('<','\\u003c')
    body=f'<div class="stats"><div>Clientes: {len(clients)}</div><div>Veiculos: {len(vs)}</div><div>Rastreadores: {len(ts)}</div></div><p>AMBIENTE DE TESTE — posições simuladas, não representam veículos reais.</p>'
    if admin and page=='monitor':body+='<form method="post" action="/simulate"><button>Simular novas posições GPS</button></form>'
    body+='<div id="map" style="height:420px;background:#dce7dc">Mapa requer internet.</div><script>if(window.L){const m=L.map("map").setView([-22.3145,-49.0587],13);L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png",{maxZoom:19,attribution:"&copy; OpenStreetMap contributors"}).addTo(m);const pts='+payload+';const bounds=[];pts.forEach(p=>{const xy=[p.lat,p.lon];const label=document.createElement("span");label.textContent=p.plate+" | SIMULADO | "+p.speed+" km/h";L.circleMarker(xy,{radius:7}).addTo(m).bindPopup(label);bounds.push(xy)});if(bounds.length)m.fitBounds(bounds,{maxZoom:15,padding:[25,25]});}</script>'
    body+=table(vs,['name','plate','model']) if page=='monitor' else ''
    body+='<h3>'+('Últimas posições' if page=='monitor' else 'Histórico (até 500 registros)')+'</h3>'+table(points,['plate','recorded','lat','lon','speed','source'])

   elif page in ('history','reports','export_reports'):
    params=urllib.parse.parse_qs(q.query); tz=datetime.timezone(datetime.timedelta(hours=-3)); today=now().astimezone(tz).date(); start=params.get('start',[(today-datetime.timedelta(days=7)).isoformat()+'T00:00'])[0]; end=params.get('end',[today.isoformat()+'T23:59'])[0]; vid=params.get('vehicle',[''])[0]
    body='<form method="get" action="/'+('history' if page=='history' else 'reports')+'"><label>De <input type="datetime-local" name="start" value="'+e(start)+'" required></label><label>Até <input type="datetime-local" name="end" value="'+e(end)+'" required></label><select name="vehicle"><option value="">Todos os veículos</option>'+''.join(f'<option value="{v["id"]}" '+('selected' if str(v['id'])==vid else '')+'>'+e(v['plate'])+'</option>' for v in vs)+'</select><button>Consultar</button></form><p>Horário de Brasília. Ambiente de teste: posições simuladas.</p>'
    try:
     lo=datetime.datetime.fromisoformat(start).replace(tzinfo=tz); hi=datetime.datetime.fromisoformat(end).replace(tzinfo=tz)+datetime.timedelta(minutes=1)
     if hi<=lo or hi-lo>datetime.timedelta(days=32):raise ValueError()
     chosen=[v for v in vs if not vid or str(v['id'])==vid]
     if vid and not chosen:raise ValueError()
     result=[]; points=[]
     for v in chosen:
      rr=c.execute('SELECT p.*,v.plate FROM positions p JOIN vehicles v ON v.id=p.vehicle AND v.client=p.client WHERE p.vehicle=? AND p.client=? AND recorded>=? AND recorded<? ORDER BY recorded,id LIMIT 10001',(v['id'],v['client'],lo.astimezone(datetime.timezone.utc).isoformat(),hi.astimezone(datetime.timezone.utc).isoformat())).fetchall()
      if len(rr)>10000:raise ValueError()
      points.extend(dict(r) for r in rr)
      rule=c.execute('SELECT speed FROM alert_rules WHERE client=?',(v['client'],)).fetchone(); limit=rule['speed'] if rule else 50
      for source in sorted(set(r['source'] for r in rr)) or ['SEM DADOS']:
       pts=[r for r in rr if r['source']==source]; speeds=[r['speed'] for r in pts]; pairs=[(a,b,(datetime.datetime.fromisoformat(b['recorded'])-datetime.datetime.fromisoformat(a['recorded'])).total_seconds()) for a,b in zip(pts,pts[1:])]; valid=[(a,b,t) for a,b,t in pairs if 0<t<=300]; result.append({'Placa':v['plate'],'Fonte':source,'Posições':len(pts),'Distância GPS estimada (km)':round(sum(distance(a,b) for a,b,t in valid),2) if pts else '—','Velocidade média amostral':round(sum(speeds)/len(speeds),1) if speeds else '—','Máxima (km/h)':max(speeds) if speeds else '—','Amostras a 0 km/h':sum(x==0 for x in speeds),'Minutos parados estimados':round(sum(t for a,b,t in valid if a['speed']==b['speed']==0)/60,1),'Minutos em movimento estimados':round(sum(t for a,b,t in valid if a['speed']>0 and b['speed']>0)/60,1),'Minutos indeterminados':round(sum(t for a,b,t in valid if (a['speed']==0)!=(b['speed']==0))/60,1),'Amostras acima do limite':sum(x>limit for x in speeds),'Limite atual (km/h)':limit,'Intervalos excluídos':len(pairs)-len(valid)})
     keys=['Placa','Fonte','Posições','Distância GPS estimada (km)','Velocidade média amostral','Máxima (km/h)','Amostras a 0 km/h','Minutos parados estimados','Minutos em movimento estimados','Minutos indeterminados','Amostras acima do limite','Limite atual (km/h)','Intervalos excluídos']
     if page=='export_reports':
      out=io.StringIO(); w=csv.writer(out,delimiter=';'); w.writerow(keys)
      for r in result:w.writerow([("'"+str(r[k])) if str(r[k]).startswith(('=','+','-','@')) else str(r[k]).replace('.',',') if isinstance(r[k],float) else r[k] for k in keys])
      self.send_response(200);self.send_header('Content-Type','text/csv; charset=utf-8');self.send_header('Content-Disposition','attachment; filename="GESTAO_DE_FROTAS_relatorio.csv"');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(out.getvalue().encode('utf-8-sig'));return
     if page=='reports':body+='<p><a href="/report_orders">Relatório de OS</a> | <a href="/report_offline">Comunicação atual</a> | <a href="/report_fences">Cercas eletrônicas</a> | <button onclick="window.print()">Imprimir / Salvar PDF</button></p><p>Movimento: ambas as amostras com velocidade positiva. Transições são indeterminadas. Excesso: amostras acima da regra atual, não eventos distintos.</p>'+ '<p>Distância em linha reta entre amostras; não equivale ao hodômetro. Paradas estimadas entre duas amostras consecutivas a zero. Intervalos superiores a 5 minutos ou sem duração são excluídos. Dados simulados não comprovam viagens.</p><a href="/export_reports?'+e(urllib.parse.urlencode(dict(start=start,end=end,vehicle=vid)))+'">Exportar CSV para Excel</a>'+table(result,keys)
     else:
      payload=json.dumps(points,ensure_ascii=True).replace('<','\\u003c'); body+='<div id="map" style="height:420px">Mapa requer internet.</div><script>if(window.L){const m=L.map("map").setView([-22.3145,-49.0587],13);L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png",{attribution:"&copy; OpenStreetMap contributors"}).addTo(m);const pts='+payload+';const groups={},bounds=[];pts.forEach(p=>{const xy=[p.lat,p.lon];const k=p.vehicle+":"+p.source;(groups[k]??=[]).push(p);bounds.push(xy);const label=document.createElement("span");label.textContent=p.plate+" | "+p.speed+" km/h";L.circleMarker(xy,{radius:4}).addTo(m).bindPopup(label)});Object.values(groups).forEach((g,i)=>{for(let j=1;j<g.length;j++){const a=g[j-1],b=g[j],dt=(Date.parse(b.recorded)-Date.parse(a.recorded))/1000;if(dt>0&&dt<=300)L.polyline([[a.lat,a.lon],[b.lat,b.lon]],{color:["#17664b","#2459a8","#ad521b","#803d9b"][i%4]}).addTo(m)}});if(bounds.length)m.fitBounds(bounds,{maxZoom:15});}</script><p>Linhas retas entre amostras; não representam necessariamente as vias percorridas.</p><h3>Posições: '+str(len(points))+'</h3>'+table(sorted(points,key=lambda r:r['recorded'],reverse=True),['plate','recorded','lat','lon','speed','source'])
    except (ValueError,OverflowError):
     if page=='export_reports':return self.send('Filtro inválido ou volume excessivo',400)
     body+='<p>Filtro inválido ou volume excessivo. Selecione até 31 dias e reduza o período se necessário.</p>'
   elif page in ('report_orders','export_orders','report_offline'):
    params=urllib.parse.parse_qs(q.query); vid=params.get('vehicle',[''])[0]; chosen=[v for v in vs if not vid or str(v['id'])==vid]
    if vid and not chosen:return self.send('Veículo inválido',400)
    body='<p><a href="/reports">Voltar aos relatórios</a> | <button onclick="window.print()">Imprimir / Salvar PDF</button></p><form method="get"><select name="vehicle"><option value="">Todos os veículos</option>'+''.join(f'<option value="{v["id"]}" '+('selected' if str(v['id'])==vid else '')+'>'+e(v['plate'])+'</option>' for v in vs)+'</select><button>Consultar</button></form>'
    if page=='report_offline':
     cf=params.get('client',[''])[0]; state=params.get('status',[''])[0]
     chosen=[v for v in chosen if not cf or str(v['client'])==cf]
     def select_filter(name,items,selected,label):return '<select name="'+name+'"><option value="">'+label+'</option>'+''.join('<option value="'+e(k)+'"'+(' selected' if str(k)==selected else '')+'>'+e(n)+'</option>' for k,n in items)+'</select>'
     body='<p><a href="/">Voltar ao painel gerencial</a> | <a href="/reports">Relatórios</a> | <button onclick="window.print()">Imprimir / Salvar PDF</button></p><form method="get">'+select_filter('client',[(r['id'],r['name']) for r in clients],cf,'Todos os clientes')+select_filter('vehicle',[(v['id'],v['plate']) for v in vs],vid,'Todos os veículos')+select_filter('status',[(x,x) for x in ('Recente','Atrasada','Sem posição')],state,'Todas as situações')+'<button>Consultar</button> <a href="/report_offline">Limpar filtros</a></form>'
    result=[]
    for v in chosen:
     if page=='report_offline':
      rule=c.execute('SELECT offline FROM alert_rules WHERE client=?',(v['client'],)).fetchone(); limit=rule['offline'] if rule else 30
      r=c.execute('SELECT * FROM positions WHERE vehicle=? AND client=? ORDER BY recorded DESC,id DESC LIMIT 1',(v['id'],v['client'])).fetchone(); age=max(0,(now()-datetime.datetime.fromisoformat(r['recorded'])).total_seconds()/60) if r else None
      result.append({'Cliente':v['name'],'Placa':v['plate'],'Última posição':localtime(r['recorded']) if r else '—','Fonte':r['source'] if r else 'SEM DADOS','Atraso (min)':round(age,1) if age is not None else '—','Limite (min)':limit,'Situação':'Sem posição' if r is None else 'Atrasada' if age>limit else 'Recente'})
     else:
      for o in c.execute('SELECT * FROM work_orders WHERE vehicle=? AND client=? ORDER BY id DESC',(v['id'],v['client'])):
       result.append({'OS':o['id'],'Cliente':v['name'],'Placa':v['plate'],'Motorista':o['driver'],'Serviço':o['service'],'Local':o['address'],'Início previsto':o['start'],'Término previsto':o['finish'],'Situação':o['status']})
    keys=['Cliente','Placa','Última posição','Fonte','Atraso (min)','Limite (min)','Situação'] if page=='report_offline' else ['OS','Cliente','Placa','Motorista','Serviço','Local','Início previsto','Término previsto','Situação']
    if page=='export_orders':
     out=io.StringIO(); w=csv.writer(out,delimiter=';'); w.writerow(keys)
     for r in result:w.writerow(["'"+str(r[k]) if str(r[k]).startswith(('=','+','-','@','\t','\r','\n')) else r[k] for k in keys])
     self.send_response(200);self.send_header('Content-Type','text/csv; charset=utf-8');self.send_header('Content-Disposition','attachment; filename="GESTAO_DE_FROTAS_OS.csv"');self.end_headers();self.wfile.write(out.getvalue().encode('utf-8-sig'));return
    if page=='report_offline':
     result=[r for r in result if not state or r['Situação']==state]
     body+='<h3>Comunicação atual — '+e(len(result))+' veículo(s)</h3><p>Posições de teste não comprovam comunicação real.</p>'
    else:body+='<h3>Ordens de serviço — '+str(len(result))+'</h3><a href="/export_orders?'+e(urllib.parse.urlencode(dict(vehicle=vid)))+'">Exportar CSV para Excel</a>'
    body+=table(result,keys)
   elif page=='conversations':
    if not admin:return self.send('Acesso negado',403)
    body=conversation_view(c,u)
   elif page=='notices':
    if not admin:return self.send('Acesso negado',403)
    body=notice_view(c,u,filters=urllib.parse.parse_qs(q.query))
   elif page=='vehicle_requests':
    if not admin:return self.send('Acesso negado',403)
    body=request_view(c,u)
   elif page=='reservations':
    f=urllib.parse.parse_qs(q.query); cf=f.get('client',[''])[0]; vf=f.get('vehicle',[''])[0]
    def ropts(rows,label,chosen=''):return ''.join('<option value="'+e(r['id'])+'" '+('selected' if str(r['id'])==chosen else '')+'>'+e(r[label])+'</option>' for r in rows)
    body='<p>Agenda administrativa de teste. Horários de Brasília. Reservas não autorizam circulação nem acionam rastreadores. A disponibilidade atual não garante disponibilidade futura.</p><form method="get"><select name="client"><option value="">Todos os clientes</option>'+ropts(clients,'name',cf)+'</select><select name="vehicle"><option value="">Todos os veículos</option>'+ropts(vs,'plate',vf)+'</select><button>Filtrar</button></form>'
    if admin:
     drivers=c.execute('SELECT d.*,c.name cliente FROM drivers d JOIN clients c ON c.id=d.client WHERE d.active=1 ORDER BY c.name,d.name').fetchall()
     allowed={str(v['id']):[str(r['driver']) for r in c.execute('SELECT driver FROM driver_permissions WHERE vehicle=? AND ended IS NULL',(v['id'],))] for v in vs}
     body+='<h3>Nova reserva</h3><form method="post" action="/reservation_add"><label>Veículo</label><select id="reserve_vehicle" name="vehicle" required>'+''.join('<option value="'+e(v['id'])+'">'+e(v['name']+' — '+v['plate'])+'</option>' for v in vs)+'</select><label>Motorista</label><select id="reserve_driver" name="driver" required>'+''.join('<option value="'+e(r['id'])+'">'+e(r['cliente']+' — '+r['name'])+'</option>' for r in drivers)+'</select><label>Início</label><input type="datetime-local" name="start" required><label>Término</label><input type="datetime-local" name="finish" required><input name="purpose" required maxlength="500" placeholder="Finalidade / destino"><button>Reservar</button></form>'
     body+='<script>const allowed='+json.dumps(allowed)+';const rv=document.getElementById("reserve_vehicle"),rd=document.getElementById("reserve_driver");const allDrivers=Array.from(rd.options);function refreshDrivers(){const old=rd.value;rd.replaceChildren(new Option("Selecione motorista autorizado",""));for(const opt of allDrivers){if((allowed[rv.value]||[]).includes(opt.value))rd.append(opt.cloneNode(true));}if(Array.from(rd.options).some(o=>o.value===old))rd.value=old;}rv.addEventListener("change",refreshDrivers);refreshDrivers();</script>'
    rows=c.execute('SELECT r.*,v.plate,d.name motorista,cl.name cliente FROM reservations r JOIN vehicles v ON v.id=r.vehicle JOIN drivers d ON d.id=r.driver JOIN clients cl ON cl.id=r.client ORDER BY r.start DESC').fetchall()
    rows=[r for r in rows if r['client'] in ids and (not cf or str(r['client'])==cf) and (not vf or str(r['vehicle'])==vf)]
    body+=table([{'ID':r['id'],'Cliente':r['cliente'],'Placa':r['plate'],'Motorista':r['motorista'],'Início':datetime.datetime.fromisoformat(r['start']).strftime('%d/%m/%Y %H:%M'),'Término':datetime.datetime.fromisoformat(r['finish']).strftime('%d/%m/%Y %H:%M'),'Finalidade':r['purpose'],'Situação':r['status'],'Operador':r['actor'],'Cancelamento':(r['cancel_reason']+' — '+r['cancelled_by']) if r['cancelled_by'] else ''} for r in rows],['ID','Cliente','Placa','Motorista','Início','Término','Finalidade','Situação','Operador','Cancelamento'])
    if admin:
     for r in rows:
      body+='<section><h3>Reserva #'+e(r['id'])+' — '+e(r['plate'])+'</h3>'+trip_view(c,r)+'</section>' if c.execute('SELECT 1 FROM reservation_trips WHERE reservation=?',(r['id'],)).fetchone() else ''
      if r['status']=='Reservada':body+='<form method="post" action="/reservation_cancel"><input type="hidden" name="id" value="'+e(r['id'])+'"><input name="reason" required maxlength="500" placeholder="Motivo"><button>Cancelar reserva #'+e(r['id'])+'</button></form>'
    body+='<p>Emitido em '+e(localtime(now().isoformat()))+' (Brasília)</p><button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='availability':
    f=urllib.parse.parse_qs(q.query); cf=f.get('client',[''])[0]; vf=f.get('vehicle',[''])[0]; sf=f.get('state',[''])[0]
    states=['Sem restrição registrada','Em utilização','Em manutenção preventiva','Em manutenção corretiva','Indisponível administrativamente']
    selected=[v for v in vs if (not cf or str(v['client'])==cf) and (not vf or str(v['id'])==vf)]
    rows=[(v,*availability(c,v)) for v in selected]; rows=[r for r in rows if not sf or r[1]==sf]
    def opt(rows,key,label,chosen):return ''.join('<option value="'+e(r[key])+'" '+('selected' if str(r[key])==chosen else '')+'>'+e(r[label])+'</option>' for r in rows)
    body='<p>Visão administrativa de teste. Sem restrição registrada não significa veículo apto à circulação. Não bloqueia veículos nem utiliza GPS como prova de disponibilidade.</p><form method="get"><select name="client"><option value="">Todos os clientes</option>'+opt(clients,'id','name',cf)+'</select><select name="vehicle"><option value="">Todos os veículos</option>'+opt(vs,'id','plate',vf)+'</select><select name="state"><option value="">Todas as situações</option>'+''.join('<option '+('selected' if x==sf else '')+'>'+e(x)+'</option>' for x in states)+'</select><button>Filtrar</button></form>'
    body+='<div class="stats">'+''.join('<div>'+e(x)+'<h2>'+str(sum(r[1]==x for r in rows))+'</h2></div>' for x in states)+'</div>'
    body+=table([{'Cliente':v['name'],'Placa':v['plate'],'Situação':st,'Motivos':'; '.join(rs) or 'Nenhuma restrição identificada nas fontes consultadas'} for v,st,rs in rows],['Cliente','Placa','Situação','Motivos'])
    if admin:
     body+='<form method="post" action="/availability_set"><select name="vehicle">'+opt(vs,'id','plate',vf)+'</select><select name="state"><option>Indisponível administrativamente</option><option>Em manutenção preventiva</option><option>Liberar restrição</option></select><input name="note" required maxlength="500" placeholder="Motivo / conferência"><button>Registrar situação</button></form>'
    history=[]
    for v,st,rs in rows:
     for r in c.execute('SELECT * FROM availability_events WHERE vehicle=? ORDER BY id DESC',(v['id'],)):
      history.append({'Placa':v['plate'],'Registro':r['state'],'Motivo':r['note'],'Operador':r['actor'],'recorded':r['recorded']})
    body+='<h3>Histórico administrativo</h3>'+table(history,['Placa','Registro','Motivo','Operador','recorded'])+'<p>Emitido em '+e(localtime(now().isoformat()))+' (Brasília)</p><button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='repairs':
    body='<p>Controle administrativo de teste. Não autoriza circulação. Custos registrados após conferência do reparo.</p>'
    shops=c.execute('SELECT * FROM repair_shops ORDER BY name').fetchall() if admin else c.execute('SELECT * FROM repair_shops WHERE client=?',(u['client'],)).fetchall()
    if admin:
     vo=''.join('<option value="'+str(v['id'])+'">'+e(v['name'])+' — '+e(v['plate'])+'</option>' for v in vs)
     so='<option value="">A definir</option>'+''.join('<option value="'+str(r['id'])+'">'+e(r['name'])+' (cliente '+str(r['client'])+')</option>' for r in shops)
     ii='<option value="">Sem checklist</option>'+''.join('<option value="'+str(r['id'])+'">#'+str(r['id'])+' — '+e(r['plate'])+' — '+e(r['note'])+'</option>' for r in c.execute('SELECT i.*,v.plate FROM inspections i JOIN vehicles v ON v.id=i.vehicle WHERE i.id NOT IN (SELECT inspection FROM repairs WHERE inspection IS NOT NULL)') if 'Não conforme' in json.loads(r['items']).values())
     body+='<h3>Cadastrar oficina</h3><form method="post" action="/repair_shop">'+sel+'<input name="name" placeholder="Oficina" required maxlength="150"><input name="contact" placeholder="Contato" maxlength="150"><button>Cadastrar</button></form><h3>Nova solicitação</h3><form method="post" action="/repair_add"><select name="vehicle">'+vo+'</select><select name="inspection">'+ii+'</select><select name="shop">'+so+'</select><input name="defect" placeholder="Defeito" required maxlength="500"><select name="priority"><option>Normal</option><option>Alta</option><option>Crítica</option></select><input name="responsible" placeholder="Responsável" required maxlength="150"><input type="date" name="due" required><button>Abrir solicitação</button></form>'
    body+='<h3>Oficinas</h3>'+table(shops,['name','contact'])+'<h3>Solicitações</h3>'
    for v in vs:
     for r in c.execute('SELECT r.*,s.name AS shop_name FROM repairs r LEFT JOIN repair_shops s ON s.id=r.shop WHERE r.vehicle=? ORDER BY r.id DESC',(v['id'],)):
      body+='<section><h3>#'+str(r['id'])+' — '+e(v['plate'])+' — '+e(r['status'])+'</h3><p>'+e(r['defect'])+' | Prioridade: '+e(r['priority'])+' | Prazo: '+e(brdate(r['due']))+'</p><p>Responsável: '+e(r['responsible'])+' | Oficina: '+e(r['shop_name'])+' | Checklist: '+e(r['inspection'])+' | Aberta por: '+e(r['actor'])+'</p>'
      if r['status']=='Concluída':body+='<p>Conferência: '+e(r['note'])+' | Data: '+e(brdate(r['done_date']))+' | Operador: '+e(r['closed_by'])+' | Peças R$ '+f"{r['parts']/100:.2f}"+' | Mão de obra R$ '+f"{r['labor']/100:.2f}"+'</p>'
      elif admin:
       if r['status']=='Aberta':body+='<form method="post" action="/repair_start"><input type="hidden" name="id" value="'+str(r['id'])+'"><button>Iniciar reparo</button></form>'
       else:body+='<form method="post" action="/repair_close"><input type="hidden" name="id" value="'+str(r['id'])+'"><input type="number" name="parts" min="0" step="0.01" placeholder="Peças R$" required><input type="number" name="labor" min="0" step="0.01" placeholder="Mão de obra R$" required><input name="note" placeholder="Conferência do reparo" required maxlength="1000"><button>Concluir após conferência</button></form>'
      body+='</section>'
    body+='<button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='inspections':
    body='<style>@media print{.inspection-print{break-inside:avoid}.inspection-print p{margin:3px 0}.inspection-print img{max-height:150px!important;width:auto!important}}</style><p>Inspeção manual de teste. Não autoriza circulação nem bloqueia veículos.</p>'
    if admin:body+=inspection_form(c,vs,c.execute('SELECT * FROM drivers WHERE active=1').fetchall())
    body+='<button onclick="window.print()">Imprimir / Salvar PDF</button>'
    for cid in ids:
     for r in c.execute('SELECT i.*,v.plate,d.name FROM inspections i JOIN vehicles v ON v.id=i.vehicle JOIN drivers d ON d.id=i.driver WHERE i.client=? ORDER BY i.id DESC',(cid,)):
      body+='<section class="inspection-print"><h3>'+e(r['plate'])+' — '+e(r['kind'])+' #'+str(r['id'])+'</h3><p>'+e(r['name'])+' | '+e(localtime(r['recorded']))+' | '+str(r['km'])+' km | '+e(r['model'])+'</p>'+''.join('<p>'+e(k)+': '+e(v)+'</p>' for k,v in json.loads(r['items']).items())+'<p>'+e(r['note'])+'</p><p>Operador: '+e(r['actor'])+'</p>'
      if r['photo']:body+='<img style="max-width:320px" src="data:image/jpeg;base64,'+base64.b64encode(r['photo']).decode()+'">'
      if r['resolved']:body+='<p>Tratada: '+e(r['resolved'])+'</p>'
      elif admin and 'Não conforme' in json.loads(r['items']).values():body+='<form method="post" action="/inspection_resolve"><input type="hidden" name="id" value="'+str(r['id'])+'"><button>Marcar ocorrência tratada</button></form>'
      body+='</section>'
   elif page=='central_alerts':
    f=urllib.parse.parse_qs(q.query); cf=f.get('client',[''])[0]; cat=f.get('category',[''])[0]; pri=f.get('priority',[''])[0]
    names={r['id']:r['name'] for r in clients}; rows=[]
    def add(cid,category,priority,subject,detail,link):
     if cid in names and (not cf or str(cid)==cf):rows.append((priority,category,names[cid],subject,detail,link))
    def document(r,category,subject,link):
     n=doc_days(r['due'])
     if n is None or n<=60:add(r['client'],category,'Atenção' if n is None or n>30 else 'Crítica' if n<=0 else 'Alta',subject,r['kind']+' — '+doc_status(r['due'])+' | '+brdate(r['due']),link)
    if admin:
     for r in doc_rows(c):document(r,'Motoristas',r['motorista'],'/driver_docs?driver='+str(r['driver']))
     for r in vehicle_doc_rows(c):document(r,'Veículos',r['plate'],'/vehicle_docs?vehicle='+str(r['vehicle']))
     for r in c.execute("SELECT * FROM drivers x WHERE active=1 AND NOT EXISTS(SELECT 1 FROM driver_docs d WHERE d.driver=x.id AND d.kind='CNH' AND d.superseded=0 AND d.due<>'')"):
      add(r['client'],'Motoristas','Alta',r['name'],'CNH sem validade cadastrada','/driver_docs?driver='+str(r['id']))
    for v in vs:
     vid,cid=v['id'],v['client']; plate=v['plate']
     if admin and not c.execute("SELECT 1 FROM vehicle_docs WHERE vehicle=? AND kind='Licenciamento' AND superseded=0 AND due<>''",(vid,)).fetchone():add(cid,'Veículos','Atenção',plate,'Licenciamento sem prazo cadastrado','/vehicle_docs?vehicle='+str(vid))
     odo=c.execute('SELECT km FROM maint_odometer WHERE vehicle=?',(vid,)).fetchone()
     for p in c.execute('SELECT * FROM maint_plans WHERE vehicle=?',(vid,)):
      dk,dd,st=maint_status(p,odo['km'] if odo else None,maint_today())
      if st in ('Vencida','Próxima','Sem odômetro'):add(cid,'Manutenção','Crítica' if st=='Vencida' else 'Alta' if st=='Próxima' else 'Atenção',plate,st+' — plano #'+str(p['id']),'/maintenance?vehicle='+str(vid))
     pos=c.execute('SELECT * FROM positions WHERE vehicle=? AND client=? ORDER BY julianday(recorded) DESC,id DESC LIMIT 1',(vid,cid)).fetchone(); rule=c.execute('SELECT * FROM alert_rules WHERE client=?',(cid,)).fetchone(); limit=rule['offline'] if rule else 30
     if not pos:add(cid,'Rastreamento','Alta',plate,'Sem posição registrada','/alerts')
     elif (now()-datetime.datetime.fromisoformat(pos['recorded'])).total_seconds()>limit*60:add(cid,'Rastreamento','Alta',plate,'Última posição atrasada — '+pos['source'],'/alerts')
     for o in c.execute("SELECT * FROM work_orders WHERE vehicle=? AND client=? AND status IN ('Aberta','Em execução')",(vid,cid)):
      if o['finish']<datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=-3))).strftime('%Y-%m-%dT%H:%M'):add(cid,'Ordens de serviço','Alta',plate,'OS #'+str(o['id'])+' — prazo encerrado','/orders')
    for cid in ids:
     for r in c.execute("SELECT * FROM driver_events WHERE client=? AND result!='Autorizado' ORDER BY id DESC LIMIT 100",(cid,)):
      add(cid,'Identificação','Atenção',r['plate'],r['result']+' — evento simulado '+localtime(r['recorded']),'/alerts')
    for cid in ids:
     for r in c.execute('SELECT i.*,v.plate FROM inspections i JOIN vehicles v ON v.id=i.vehicle WHERE i.client=? AND i.resolved IS NULL',(cid,)):
      if 'Não conforme' in json.loads(r['items']).values():add(cid,'Inspeções','Alta',r['plate'],'Checklist #'+str(r['id'])+' — não conformidade; avaliar manutenção','/inspections')
    rows=[r for r in rows if (not cat or r[1]==cat) and (not pri or r[0]==pri)]; rows.sort(key=lambda r:({'Crítica':0,'Alta':1,'Atenção':2}[r[0]],r[1],r[2],r[3]))
    def choices(values,selected):return ''.join('<option value="'+e(k)+'" '+('selected' if k==selected else '')+'>'+e(v)+'</option>' for k,v in values)
    categories=['Motoristas','Veículos','Manutenção','Rastreamento','Ordens de serviço','Identificação'] if admin else ['Manutenção','Rastreamento','Ordens de serviço','Identificação']
    categories.append('Inspeções')
    body='<p>AMBIENTE DE TESTE — consulta atual, sem envio externo ou bloqueio. Identificações são histórico simulado (até 100 por cliente), não pendências confirmadas. Prioridades administrativas sugeridas.</p><form method="get"><select name="client"><option value="">Todos os clientes</option>'+choices([(str(k),v) for k,v in names.items()],cf)+'</select><select name="category"><option value="">Todas as categorias</option>'+choices([(k,k) for k in categories],cat)+'</select><select name="priority"><option value="">Todas as prioridades</option>'+choices([(k,k) for k in ('Crítica','Alta','Atenção')],pri)+'</select><button>Filtrar</button></form>'
    body+='<div class="stats">'+''.join('<div>'+e(k)+'<h2>'+str(sum(r[0]==k for r in rows))+'</h2></div>' for k in ('Crítica','Alta','Atenção'))+'</div><p>Total de registros: '+str(len(rows))+'</p><table><tr><th>Prioridade</th><th>Categoria</th><th>Cliente</th><th>Referência</th><th>Ocorrência</th><th>Ação</th></tr>'+''.join('<tr><td>'+doc_badge('Vencido' if r[0]=='Crítica' else 'Até 30 dias' if r[0]=='Alta' else 'Até 60 dias').replace('Vencido' if r[0]=='Crítica' else 'Até 30 dias' if r[0]=='Alta' else 'Até 60 dias',r[0])+'</td>'+''.join('<td>'+e(x)+'</td>' for x in r[1:5])+'<td><a href="'+e(r[5])+'">Consultar</a></td></tr>' for r in rows)+'</table><p>Emitido em '+e(localtime(now().isoformat()))+' (Brasília)</p><button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='alerts':
    body='<p>Alertas calculados na consulta: última posição acima do limite, ausência de posições ou comunicação atrasada. Sem envio externo. Dados simulados.</p>'
    if admin:
     selected=urllib.parse.parse_qs(q.query).get('client',[str(ids[0]) if ids else ''])[0]; rule=c.execute('SELECT * FROM alert_rules WHERE client=?',(selected,)).fetchone(); sp,off=(rule['speed'],rule['offline']) if rule else (50,30); chosen='<select name="client" onchange="location.href=\'/alerts?client=\'+this.value">'+''.join(f'<option value="{cl["id"]}" '+('selected' if str(cl['id'])==selected else '')+'>'+e(cl['name'])+'</option>' for cl in clients)+'</select>'; body+='<form method="post" action="/rules">'+chosen+'<label>Limite km/h <input type="number" name="speed" min="1" max="250" value="'+e(sp)+'" required></label><label>Sem comunicação (min) <input type="number" name="offline" min="1" max="10080" value="'+e(off)+'" required></label><button>Salvar regra</button></form>'
    rules=[]; alerts=[]
    for cl in clients:
     rule=c.execute('SELECT * FROM alert_rules WHERE client=?',(cl['id'],)).fetchone(); speed,offline=(rule['speed'],rule['offline']) if rule else (50,30); rules.append({'Cliente':cl['name'],'Limite km/h':speed,'Atraso (min)':offline})
     for v in vs:
      if v['client']!=cl['id']:continue
      r=c.execute('SELECT * FROM positions WHERE vehicle=? AND client=? ORDER BY recorded DESC,id DESC LIMIT 1',(v['id'],cl['id'])).fetchone(); events=[]
      if not r:events.append('Sem posição recebida')
      else:
       if r['speed']>speed:events.append('Última velocidade acima do limite')
       if (now()-datetime.datetime.fromisoformat(r['recorded'])).total_seconds()>offline*60:events.append('Comunicação atrasada')
      for event in events:alerts.append({'Cliente':cl['name'],'Placa':v['plate'],'Alerta':event,'Última posição UTC':r['recorded'] if r else '—','Fonte':r['source'] if r else '—'})
    body+=table(rules,['Cliente','Limite km/h','Atraso (min)'])+table(alerts,['Cliente','Placa','Alerta','Última posição UTC','Fonte'])
    ev=c.execute("SELECT * FROM driver_events WHERE result!='Autorizado'"+('' if admin else ' AND client=?')+' ORDER BY id DESC LIMIT 100',() if admin else (u['client'],)).fetchall()
    body+='<h3>Alertas de identificação — SIMULADOS (até 100)</h3>'+table([{'Placa':r['plate'],'Motorista':r['driver_name'],'Alerta':r['result'],'Horário':localtime(r['recorded'])} for r in ev],['Placa','Motorista','Alerta','Horário'])
    fe=[]
    for f in c.execute('SELECT f.*,cl.name client_name FROM fences f JOIN clients cl ON cl.id=f.client'+('' if admin else ' WHERE f.client=?'),() if admin else (u['client'],)):
     for v in vs:
      if v['client']!=f['client']:continue
      _,events,_=fence_samples(c,f,v['id'])
      fe.extend((t,{'Cliente':f['client_name'],'Cerca':f['name']+' #'+str(f['id']),'Placa':v['plate'],'Horário':localtime(t),'Evento':a}) for t,a in events if a in ('Entrada observada','Saída observada'))
    body+='<h3>Alertas de cercas — SIMULAÇÃO (até 100 recentes)</h3><p>Histórico calculado na consulta; sem envio externo.</p>'+table([r for t,r in sorted(fe,key=lambda x:x[0],reverse=True)[:100]],['Cliente','Cerca','Placa','Horário','Evento'])
   elif page=='vehicle_docs':
    if not admin:return self.send('Acesso restrito ao administrador',403)
    f=urllib.parse.parse_qs(q.query); selected=f.get('vehicle',[''])[0]; status=f.get('status',[''])[0]; cf=f.get('client',[''])[0]
    vehicles=c.execute('SELECT x.*,cl.name cliente FROM vehicles x JOIN clients cl ON cl.id=x.client ORDER BY cl.name,x.plate').fetchall()
    vehicles=[r for r in vehicles if not cf or str(r['client'])==cf]
    body=vehicle_doc_summary(c,int(cf) if cf.isdigit() else None)+'<p>Use apenas dados fictícios neste ambiente HTTP. Não registre dados reais neste ambiente.</p><form method="get"><select name="client"><option value="">Todos os clientes</option>'+''.join('<option value="'+e(cl['id'])+'" '+('selected' if cf==str(cl['id']) else '')+'>'+e(cl['name'])+'</option>' for cl in clients)+'</select><select name="vehicle"><option value="">Todos os veículos</option>'+''.join('<option value="'+e(r['id'])+'" '+('selected' if selected==str(r['id']) else '')+'>'+e(r['cliente']+' — '+r['plate'])+'</option>' for r in vehicles)+'</select><select name="status"><option value="">Todos os prazos</option>'+''.join('<option '+('selected' if status==k else '')+'>'+e(k)+'</option>' for k in ('Regular','Vencido','Vence hoje','Até 7 dias','Até 15 dias','Até 30 dias','Até 60 dias','Sem prazo informado'))+'</select><button>Filtrar</button></form>'
    rows=[r for r in vehicle_doc_rows(c) if (not cf or str(r['client'])==cf) and (not selected or str(r['vehicle'])==selected) and (not status or doc_status(r['due'])==status)]
    body+=table([{'Cliente':r['cliente'],'Placa':r['plate'],'Documento':r['kind'],'Vencimento':brdate(r['due']),'Dias restantes':doc_days(r['due']) if r['due'] else '—','Situação':doc_status(r['due'])} for r in rows],['Cliente','Placa','Documento','Vencimento','Dias restantes','Situação'])
    for r in vehicles:
     if selected!=str(r['id']):continue
     profile=c.execute('SELECT data FROM vehicle_profiles WHERE vehicle=?',(r['id'],)).fetchone(); data=json.loads(profile[0]) if profile else {}
     hidden='<input type="hidden" name="vehicle" value="'+e(r['id'])+'">'
     body+='<div class="doc-edit"><h3>Ficha individual — '+e(r['plate'])+'</h3><p>'+e(r['cliente'])+' | Modelo '+e(r['model'])+'</p><form method="post" action="/vehicle_profile">'+hidden+''.join('<label>'+e(label)+' <input name="'+k+'" type="'+('date' if k in ('birth','admission') else 'text')+'" maxlength="200" value="'+e(data.get(k,''))+'"></label> ' for k,label in VEHICLE_FIELDS.items())+'<button>Salvar ficha</button></form>'
     body+='<h3>Registrar documento ou renovação</h3><form method="post" action="/vehicle_doc_add">'+hidden+'<select name="kind">'+''.join('<option>'+e(k)+'</option>' for k in VEHICLE_DOC_TYPES)+'</select><input name="number" placeholder="Número / referência" maxlength="100"><input name="category" placeholder="Referência / parcela" maxlength="30"><label>Emissão <input type="date" name="issued" required></label><label>Vencimento / renovação <input type="date" name="due"></label><input name="issuer" placeholder="Instituição" maxlength="150"><button>Registrar</button></form><p>Renovação substitui o documento do mesmo tipo; IPVA, autorização especial e outros usam também a referência/parcela. Use referência estável para renovar.</p></div>'
     body+='<h3>Ficha cadastral — '+e(r['plate'])+'</h3><p>'+e(r['cliente'])+' | Modelo '+e(r['model'])+'</p>'+table([{'Campo':label,'Informação':brdate(data.get(k)) if k in ('birth','admission') else data.get(k,'')} for k,label in VEHICLE_FIELDS.items()],['Campo','Informação'])
     hist=c.execute('SELECT * FROM vehicle_docs WHERE vehicle=? ORDER BY id DESC',(r['id'],)).fetchall()
     for old,title in [(0,'Documentos vigentes'),(1,'Histórico de renovações')]:
      body+='<h3>'+title+'</h3>'+table([{'Documento':a['kind'],'Número':a['number'],'Referência':a['category'],'Emissão':brdate(a['issued']),'Vencimento':brdate(a['due']),'Dias restantes':doc_days(a['due']) if a['due'] and not old else '—','Instituição':a['issuer'],'Situação':'Histórico' if old else doc_status(a['due']),'Operador':a['actor']} for a in hist if a['superseded']==old],['Documento','Número','Referência','Emissão','Vencimento','Dias restantes','Instituição','Situação','Operador'])
    body+='<p>Emitido em '+e(localtime(now().isoformat()))+' (Brasília) | Uso administrativo — dados de teste.</p>'
    body+='<button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='driver_docs':
    if not admin:return self.send('Acesso restrito ao administrador',403)
    f=urllib.parse.parse_qs(q.query); selected=f.get('driver',[''])[0]; status=f.get('status',[''])[0]; cf=f.get('client',[''])[0]
    drivers=c.execute('SELECT x.*,cl.name cliente FROM drivers x JOIN clients cl ON cl.id=x.client ORDER BY cl.name,x.name').fetchall()
    drivers=[r for r in drivers if not cf or str(r['client'])==cf]
    body=doc_summary(c,int(cf) if cf.isdigit() else None)+'<p>Use apenas dados fictícios neste ambiente HTTP. Não registre diagnósticos ou prontuários.</p><form method="get"><select name="client"><option value="">Todos os clientes</option>'+''.join('<option value="'+e(cl['id'])+'" '+('selected' if cf==str(cl['id']) else '')+'>'+e(cl['name'])+'</option>' for cl in clients)+'</select><select name="driver"><option value="">Todos os motoristas</option>'+''.join('<option value="'+e(r['id'])+'" '+('selected' if selected==str(r['id']) else '')+'>'+e(r['cliente']+' — '+r['name'])+'</option>' for r in drivers)+'</select><select name="status"><option value="">Todos os prazos</option>'+''.join('<option '+('selected' if status==k else '')+'>'+e(k)+'</option>' for k in ('Regular','Vencido','Vence hoje','Até 7 dias','Até 15 dias','Até 30 dias','Até 60 dias','Sem prazo informado'))+'</select><button>Filtrar</button></form>'
    rows=[r for r in doc_rows(c) if (not cf or str(r['client'])==cf) and (not selected or str(r['driver'])==selected) and (not status or doc_status(r['due'])==status)]
    body+=table([{'Cliente':r['cliente'],'Motorista':r['motorista'],'Documento':r['kind'],'Vencimento':brdate(r['due']),'Dias restantes':doc_days(r['due']) if r['due'] else '—','Situação':doc_status(r['due'])} for r in rows],['Cliente','Motorista','Documento','Vencimento','Dias restantes','Situação'])
    for r in drivers:
     if selected!=str(r['id']):continue
     profile=c.execute('SELECT data FROM driver_profiles WHERE driver=?',(r['id'],)).fetchone(); data=json.loads(profile[0]) if profile else {}
     hidden='<input type="hidden" name="driver" value="'+e(r['id'])+'">'
     body+='<div class="doc-edit"><h3>Ficha individual — '+e(r['name'])+'</h3><p>'+e(r['cliente'])+' | Matrícula '+e(r['registration'])+'</p><form method="post" action="/driver_profile">'+hidden+''.join('<label>'+e(label)+' <input name="'+k+'" type="'+('date' if k in ('birth','admission') else 'text')+'" maxlength="200" value="'+e(data.get(k,''))+'"></label> ' for k,label in PROFILE_FIELDS.items())+'<button>Salvar ficha</button></form>'
     body+='<h3>Registrar documento ou renovação</h3><form method="post" action="/driver_doc_add">'+hidden+'<select name="kind">'+''.join('<option>'+e(k)+'</option>' for k in DOC_TYPES)+'</select><input name="number" placeholder="Número / referência" maxlength="100"><input name="category" placeholder="Categoria CNH / tipo" maxlength="30"><label>Realização / emissão <input type="date" name="issued" required></label><label>Vencimento / renovação <input type="date" name="due"></label><input name="issuer" placeholder="Instituição" maxlength="150"><button>Registrar</button></form><p>Uma renovação substitui o registro vigente do mesmo tipo e categoria, mantendo histórico.</p></div>'
     body+='<h3>Ficha cadastral — '+e(r['name'])+'</h3><p>'+e(r['cliente'])+' | Matrícula '+e(r['registration'])+'</p>'+table([{'Campo':label,'Informação':brdate(data.get(k)) if k in ('birth','admission') else data.get(k,'')} for k,label in PROFILE_FIELDS.items()],['Campo','Informação'])
     hist=c.execute('SELECT * FROM driver_docs WHERE driver=? ORDER BY id DESC',(r['id'],)).fetchall()
     for old,title in [(0,'Documentos vigentes'),(1,'Histórico de renovações')]:
      body+='<h3>'+title+'</h3>'+table([{'Documento':a['kind'],'Número':a['number'],'Categoria':a['category'],'Emissão':brdate(a['issued']),'Vencimento':brdate(a['due']),'Dias restantes':doc_days(a['due']) if a['due'] and not old else '—','Instituição':a['issuer'],'Situação':'Histórico' if old else doc_status(a['due']),'Operador':a['actor']} for a in hist if a['superseded']==old],['Documento','Número','Categoria','Emissão','Vencimento','Dias restantes','Instituição','Situação','Operador'])
    body+='<p>Emitido em '+e(localtime(now().isoformat()))+' (Brasília) | Uso administrativo — dados de teste.</p>'
    body+='<button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page in ('drivers','ibuttons'):
    scope='' if admin else ' WHERE x.client=?'; args=() if admin else (u['client'],)
    drivers=c.execute('SELECT x.*,cl.name AS cliente FROM drivers x JOIN clients cl ON cl.id=x.client'+scope+' ORDER BY x.name',args).fetchall()
    buttons=c.execute('SELECT x.*,cl.name AS cliente,a.driver,d.name AS motorista FROM ibuttons x JOIN clients cl ON cl.id=x.client LEFT JOIN ibutton_assignments a ON a.ibutton=x.id AND a.ended IS NULL LEFT JOIN drivers d ON d.id=a.driver'+scope+' ORDER BY x.code',args).fetchall()
    if page=='drivers':
     body=form(sel+'<input name="name" placeholder="Nome do motorista" required maxlength="150"><input name="registration" placeholder="Matrícula" required maxlength="50">')
     for r in drivers:
      body+=table([{'Cliente':r['cliente'],'Motorista':r['name'],'Matrícula':r['registration'],'Situação':'Ativo' if r['active'] else 'Inativo'}],['Cliente','Motorista','Matrícula','Situação'])
      if admin: body+='<p><a href="/driver_docs?driver='+e(r['id'])+'">Ficha completa / CNH e exames</a></p>'
      if admin: body+='<form method="post" action="/driver_edit"><input type="hidden" name="id" value="'+e(r['id'])+'"><input name="name" required value="'+e(r['name'])+'"><input name="registration" required value="'+e(r['registration'])+'"><select name="active"><option value="1" '+('selected' if r['active'] else '')+'>Ativo</option><option value="0" '+('selected' if not r['active'] else '')+'>Inativo</option></select><button>Atualizar</button></form>'
    else:
     body='<p>Código eletrônico: preserve zeros iniciais. Cadastro experimental; não envia comandos ao veículo.</p>'+form(sel+'<input name="code" placeholder="Código iButton" required maxlength="64">')
     for r in buttons:
      body+=table([{'Cliente':r['cliente'],'Código':r['code'],'Motorista':r['motorista'] or '—','Situação':r['status']}],['Cliente','Código','Motorista','Situação'])
      if admin:
       choices=''.join(f'<option value="{d["id"]}">{e(d["name"])}</option>' for d in drivers if d['client']==r['client'] and d['active'] and not any(b['driver']==d['id'] for b in buttons))
       if r['status']=='Disponível' and not choices: body+='<p>Nenhum motorista ativo sem iButton disponível.</p>'
       if r['status']=='Disponível' and choices: body+='<form method="post" action="/ibutton_assign"><input type="hidden" name="id" value="'+e(r['id'])+'"><select name="driver" required>'+choices+'</select><button>Associar motorista</button></form>'
       body+='<form method="post" action="/ibutton_status"><input type="hidden" name="id" value="'+e(r['id'])+'"><select name="status"><option>Disponível</option><option>Extraviado</option><option>Danificado</option></select><button>Devolver / alterar situação</button></form>'
     history=c.execute('SELECT x.code,d.name AS motorista,a.started,a.ended FROM ibutton_assignments a JOIN ibuttons x ON x.id=a.ibutton JOIN drivers d ON d.id=a.driver'+scope+' ORDER BY a.id DESC',args).fetchall()
     body+='<h3>Histórico de associações</h3>'+table([{'Código':r['code'],'Motorista':r['motorista'],'Entrega':localtime(r['started']),'Devolução':localtime(r['ended']) if r['ended'] else 'Em uso'} for r in history],['Código','Motorista','Entrega','Devolução'])
   elif page=='permissions':
    scope='' if admin else ' WHERE d.client=?'; args=() if admin else (u['client'],)
    ds=c.execute('SELECT d.*,cl.name AS cliente FROM drivers d JOIN clients cl ON cl.id=d.client'+scope+' ORDER BY cl.name,d.name',args).fetchall()
    ps=c.execute('SELECT p.*,d.name AS motorista,v.plate FROM driver_permissions p JOIN drivers d ON d.id=p.driver JOIN vehicles v ON v.id=p.vehicle AND v.client=d.client'+scope+' ORDER BY p.id DESC',args).fetchall()
    body='<p>Autorizações cadastrais experimentais. Não sincronizadas com o rastreador. Selecionar toda a frota inclui somente os veículos atualmente cadastrados.</p>'
    for dr in ds:
     current={r['vehicle'] for r in ps if r['driver']==dr['id'] and not r['ended']}
     body+='<h3>'+e(dr['cliente'])+' — '+e(dr['name'])+' ('+('Ativo' if dr['active'] else 'Inativo')+')</h3>'
     vv=[v for v in vs if v['client']==dr['client']]
     if admin and dr['active']:
      body+='<form method="post" action="/permissions"><input type="hidden" name="driver" value="'+e(dr['id'])+'"><label><input type="checkbox" onchange="this.form.querySelectorAll(\'input[name^=v_]\').forEach(x=>x.checked=this.checked)">Selecionar toda a frota</label><br>'
      for v in vv: body+='<label><input type="checkbox" name="v_'+e(v['id'])+'" value="1" '+('checked' if v['id'] in current else '')+'>'+e(v['plate'])+' — '+e(v['model'])+'</label><br>'
      body+='<button>Salvar autorizações</button></form>'
     else: body+=table([{'Placa':v['plate'],'Modelo':v['model']} for v in vv if v['id'] in current],['Placa','Modelo'])
    body+='<h3>Histórico de autorizações</h3>'+table([{'Motorista':r['motorista'],'Placa':r['plate'],'Início':localtime(r['started']),'Revogação':localtime(r['ended']) if r['ended'] else 'Vigente','Concedida por':r['granted_by'],'Revogada por':r['revoked_by'] or '—'} for r in ps],['Motorista','Placa','Início','Revogação','Concedida por','Revogada por'])
   elif page=='identification':
    body='<p>SIMULAÇÃO — leitura de iButton. Não comprova condução real, não envia comandos ao veículo.</p>'
    if admin:
     body+='<form method="post" action="/identify"><select name="vehicle" required>'+''.join(f'<option value="{v["id"]}">{e(v["name"])} — {e(v["plate"])} — {e(v["model"])}</option>' for v in vs)+'</select><input name="code" placeholder="Código iButton" required maxlength="64"><button>Simular identificação</button></form>'
    events=c.execute('SELECT x.*,cl.name AS cliente FROM driver_events x JOIN clients cl ON cl.id=x.client'+('' if admin else ' WHERE x.client=?')+' ORDER BY x.id DESC LIMIT 500',() if admin else (u['client'],)).fetchall()
    body+='<h3>Histórico de identificações (até 500)</h3>'+table([{'Cliente':r['cliente'],'Placa':r['plate'],'Código':r['code'],'Motorista':r['driver_name'],'Resultado':r['result'],'Horário':localtime(r['recorded']),'Operador':r['operator']} for r in events],['Cliente','Placa','Código','Motorista','Resultado','Horário','Operador'])
    body+='<button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='usage':
    filters=urllib.parse.parse_qs(q.query); vf=filters.get('vehicle',[''])[0]; df=filters.get('driver',[''])[0]
    rows=c.execute('SELECT x.*,v.plate,cl.name AS cliente FROM usage_sessions x JOIN vehicles v ON v.id=x.vehicle JOIN clients cl ON cl.id=x.client'+('' if admin else ' WHERE x.client=?')+' ORDER BY x.id DESC',() if admin else (u['client'],)).fetchall()
    body='<p>SIMULAÇÃO — início e término manuais. Não comprova condução real. Distância GPS parcial estimada, somente amostras simuladas dentro do período; intervalos acima de 5 minutos excluídos.</p>'
    if filters.get('msg'): body+='<p><strong>'+e(filters['msg'][0])+'</strong></p>'
    vo=''.join(f'<option value="{v["id"]}">{e(v["name"])} — {e(v["plate"])}</option>' for v in vs)
    oo=''.join(f'<option value="{o["id"]}">OS {o["id"]} — {e(o["plate"])} — {e(o["driver"])}</option>' for o in c.execute("SELECT o.*,v.plate FROM work_orders o JOIN vehicles v ON v.id=o.vehicle WHERE o.status IN ('Aberta','Em execução') ORDER BY o.id DESC")) if admin else ''
    if admin: body+='<form method="post" action="/usage_start"><select name="vehicle" required>'+vo+'</select><input name="code" placeholder="Código iButton" required maxlength="64"><select name="order_id"><option value="">Sem OS</option>'+oo+'</select><button>Iniciar utilização simulada</button></form>'
    body+='<h3>Utilizações abertas</h3>'
    for r in rows:
     if r['ended'] is None:
      body+='<section>'+e(r['plate'])+' — '+e(r['driver_name'])+' | '+e(localtime(r['started']))
      if admin: body+='<form method="post" action="/usage_end"><input type="hidden" name="id" value="'+e(r['id'])+'"><button>Encerrar utilização</button></form>'
      body+='</section>'
    body+='<h3>Relatório de utilizações</h3><form method="get" action="/usage"><select name="vehicle"><option value="">Todos os veículos</option>'+vo+'</select><select name="driver"><option value="">Todos os motoristas</option>'+''.join(f'<option value="{i}">{e(n)}</option>' for i,n in sorted(set((r['driver'],r['driver_name']) for r in rows)))+'</select><button>Filtrar</button></form>'
    result=[]
    for r in rows:
     if vf and vf!=str(r['vehicle']) or df and df!=str(r['driver']): continue
     end=r['ended'] or now().isoformat(); pts=c.execute("SELECT * FROM positions WHERE vehicle=? AND client=? AND source='SIMULADO' AND julianday(recorded)>=julianday(?) AND julianday(recorded)<=julianday(?) ORDER BY julianday(recorded),id",(r['vehicle'],r['client'],r['started'],end)).fetchall()
     pairs=[(a,b) for a,b in zip(pts,pts[1:]) if 0<(datetime.datetime.fromisoformat(b['recorded'])-datetime.datetime.fromisoformat(a['recorded'])).total_seconds()<=300]
     alerts=c.execute("SELECT COUNT(*) FROM driver_events WHERE vehicle=? AND client=? AND result!='Autorizado' AND julianday(recorded)>=julianday(?) AND julianday(recorded)<=julianday(?)",(r['vehicle'],r['client'],r['started'],end)).fetchone()[0]
     result.append({'Cliente':r['cliente'],'Placa':r['plate'],'Motorista':r['driver_name'],'OS':r['order_id'] or '—','Início':localtime(r['started']),'Término':localtime(r['ended']) if r['ended'] else 'Aberta','Minutos':round((datetime.datetime.fromisoformat(end)-datetime.datetime.fromisoformat(r['started'])).total_seconds()/60,2),'GPS km estimados':round(sum(distance(a,b) for a,b in pairs),3) if pairs else 'Sem dados suficientes','Amostras':len(pts),'Alertas no veículo':alerts})
    body+='<p>Filtro: veículo '+e(next((v['plate'] for v in vs if str(v['id'])==vf),'Todos'))+' | motorista '+e(next((r['driver_name'] for r in rows if str(r['driver'])==df),'Todos'))+'</p>'+table(result,['Cliente','Placa','Motorista','OS','Início','Término','Minutos','GPS km estimados','Amostras','Alertas no veículo'])+'<p>Alertas são ocorrências no veículo durante o período, não necessariamente atribuíveis ao motorista.</p><button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='maintenance_demo' and admin:
    body=maintenance_demo_render()
   elif page=='docs_demo' and admin:
    body=docs_demo_render()
   elif page=='alert_demo' and admin:
    body=alert_demo_render()
   elif page=='fleet_demo' and admin:
    body=fleet_demo_render()
   elif page=='os_demo' and admin:
    params=urllib.parse.parse_qs(q.query); oid=params.get('id',[''])[0]; stage=params.get('stage',['8'])[0]
    orders=c.execute('SELECT o.*,v.plate,c.name FROM work_orders o JOIN vehicles v ON v.id=o.vehicle AND v.client=o.client JOIN clients c ON c.id=o.client ORDER BY o.id DESC').fetchall()
    o=next((r for r in orders if str(r['id'])==oid),None)
    body='<p><strong>DEMONSTRAÇÃO — CENÁRIO FICTÍCIO.</strong> Não altera OS, posições, alertas ou despesas operacionais. Use somente cadastros fictícios.</p><form method="get" action="/os_demo"><label>OS de referência <select name="id" required><option value="">Selecione</option>'+''.join('<option value="'+str(r['id'])+'"'+(' selected' if str(r['id'])==oid else '')+'>OS '+str(r['id'])+' | '+e(r['name'])+' | '+e(r['plate'])+'</option>' for r in orders)+'</select></label><button>Carregar cenário</button></form>'
    if o:
     stages=[('07:30','Retirada na garagem',0,-22.3145,-49.0587),('07:35','Recebimento da OS',0,-22.3145,-49.0587),('07:40','Deslocamento',25,-22.3155,-49.0600),('08:00','Chegada ao local',0,-22.3200,-49.0650),('08:05','Início dos trabalhos',0,-22.3200,-49.0650),('10:30','Conclusão do serviço (foto não fornecida)',0,-22.3200,-49.0650),('10:35','Retorno à garagem',30,-22.3180,-49.0620),('10:55','Encerramento na garagem',0,-22.3145,-49.0587),('11:00','Emissão do relatório',0,-22.3145,-49.0587)]
     idx=max(0,min(8,int(stage))) if stage.isdigit() else 8; shown=stages[:idx+1]; pts=[[r[3],r[4]] for r in shown]; km=sum(distance({'lat':a[0],'lon':a[1]},{'lat':b[0],'lon':b[1]}) for a,b in zip(pts,pts[1:])); status='Concluída' if idx>=7 else 'Em execução' if idx>=4 else 'Aberta'
     if params.get('report',[''])[0]=='1':
      from os_demo_report import render
      return self.send(render(o,stages,idx,km,print_route(pts,[[a,b] for a,b in zip(pts,pts[1:])])))
     body+='<h3>OS de referência #'+str(o['id'])+'</h3><p>'+e(o['name'])+' | '+e(o['plate'])+' | '+e(o['driver'])+'</p><p>Serviço de referência: '+e(o['service'])+' | Local cadastrado: '+e(o['address'])+'</p><p>Horários e coordenadas abaixo são fictícios e não correspondem necessariamente ao endereço cadastrado.</p><div class="stats"><div><b>Situação simulada</b><p>'+status+'</p></div><div><b>Etapa</b><p>'+str(idx+1)+'/9</p></div><div><b>Distância geométrica do cenário</b><p>'+f'{km:.3f} km'+'</p></div></div><div class="report-nav">'+''.join('<a href="/os_demo?id='+str(o['id'])+'&amp;stage='+str(i)+'">'+label+'</a> &nbsp; ' for i,label in [(0,'Reiniciar'),(max(0,idx-1),'Anterior'),(min(8,idx+1),'Próxima etapa'),(8,'Cenário completo')])+'</div>'
     body+='<div id="osdemomap" style="height:320px"></div>'+print_route(pts,[[a,b] for a,b in zip(pts,pts[1:])])+'<script>if(typeof L!=="undefined"){const pts='+json.dumps(pts)+';const m=L.map("osdemomap");L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png",{attribution:"&copy; OpenStreetMap contributors"}).addTo(m);L.polyline(pts).addTo(m);L.marker(pts[pts.length-1]).addTo(m);m.fitBounds(pts,{maxZoom:16});}</script>'
     body+=table([{'Horário':r[0],'Evento fictício':r[1],'km/h':r[2],'Latitude':r[3],'Longitude':r[4]} for r in shown],['Horário','Evento fictício','km/h','Latitude','Longitude'])+'<p>Distância em linha reta entre pontos do roteiro; não é odômetro nem percurso viário medido. Nenhuma fotografia ou assinatura real foi coletada.</p><a href="/os_demo?id='+str(o['id'])+'&amp;stage=8&amp;report=1" target="_blank">Relatório completo / PDF (9 eventos)</a>'
   elif page=='lab_map' and admin:
    params=urllib.parse.parse_qs(q.query); vf=params.get('vehicle',[''])[0]; auto=params.get('auto',['0'])[0]=='1'
    if not any(str(v['id'])==vf for v in vs): vf=str(vs[0]['id']) if vs else ''
    body='<p><strong>LABORATÓRIO — SIMULAÇÃO.</strong> Dados fictícios, separados da operação. Ignição e tensão são metadados locais. Não comprova deslocamento nem disponibilidade real.</p><form method="get" action="/lab_map"><label>Veículo <select name="vehicle">'+''.join('<option value="'+str(v['id'])+'"'+(' selected' if str(v['id'])==vf else '')+'>'+e(v['name'])+' | '+e(v['plate'])+'</option>' for v in vs)+'</select></label><label><input type="checkbox" name="auto" value="1"'+(' checked' if auto else '')+'> Atualizar a cada 15 segundos</label><button>Consultar</button></form><div class="report-nav"><a href="/vehicle_lab">Simulador de rastreadores</a></div>'
    rows=[]
    if vf:
     try:
      if db_mod.is_postgres():
       with db_mod.lab_conn() as lc:
        rows=list(reversed(lc.execute('SELECT * FROM events WHERE vehicle=? ORDER BY id DESC LIMIT 200',(int(vf),)).fetchall()))
      else:
       labpath=root/'vehicle_lab_0148.sqlite3'
       if labpath.exists():
        with db_mod.lab_conn(labpath) as lc:
         rows=list(reversed(lc.execute('SELECT * FROM events WHERE vehicle=? ORDER BY id DESC LIMIT 200',(vf,)).fetchall()))
     except db_mod.DB_ERRORS: body+='<p>Histórico indisponível.</p>'
    if rows:
     last=rows[-1]; good=[r for r in rows if r['signal']=='online' and str(r['result']).startswith('GPS fict')]; coords=[[r['lat'],r['lon']] for r in good]; segments=[]; km=0; prev=None; gaps=0
     for r in rows:
      if r['signal']!='online' or not str(r['result']).startswith('GPS fict'):
       prev=None; continue
      if prev is not None:
       dt=(datetime.datetime.fromisoformat(r['recorded'])-datetime.datetime.fromisoformat(prev['recorded'])).total_seconds()
       if 0<=dt<=300 and abs(r['lon']-prev['lon'])<=180:
        segments.append([[prev['lat'],prev['lon']],[r['lat'],r['lon']]]); km+=distance(prev,r)
       else: gaps+=1
      prev=r
     body+='<div class="stats">'+''.join('<div><b>'+e(k)+'</b><p>'+e(v)+'</p></div>' for k,v in [('Último evento',localtime(last['recorded'])),('Comunicação simulada','Conectado' if last['signal']=='online' else 'Sem sinal'),('Velocidade local',str(last['speed'])+' km/h'),('Ignição local','Ligada' if last['ignition']=='on' else 'Desligada'),('Tensão local',str(last['voltage'])+' V'),('Distância parcial',f'{km:.3f} km')])+'</div>'
     body+='<p>Últimos '+str(len(rows))+' eventos do veículo. Distância em linha reta entre amostras conectadas consecutivas, até 5 minutos; não liga trechos através de falha de sinal. Intervalos longos excluídos: '+str(gaps)+'. Estado corresponde ao último evento, não à conexão atual.</p>'
     if coords:
      body+='<p>Última posição transmitida: '+e(str(coords[-1]))+' | '+e(localtime(good[-1]['recorded']))+'</p><div id="labmap" style="height:360px;max-width:100%;background:#eef2f6"></div><p>Mapa de ruas depende de internet. Diagrama independente abaixo (verde: início; vermelho: última posição).</p>'+print_route(coords,segments)
      body+='<script>if(typeof L!=="undefined"){const pts='+json.dumps(coords)+', seg='+json.dumps(segments)+';const m=L.map("labmap");L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png",{attribution:"&copy; OpenStreetMap contributors"}).addTo(m);seg.forEach(s=>L.polyline(s,{color:"#2459a8"}).addTo(m));pts.forEach(p=>L.circleMarker(p,{radius:3}).addTo(m));L.circleMarker(pts[pts.length-1],{radius:9,color:"#b42318"}).addTo(m).bindPopup("Última posição simulada");m.fitBounds(pts,{maxZoom:16,padding:[25,25]});}else{document.getElementById("labmap").textContent="Mapa indisponível; consulte o diagrama.";}</script>'
     body+='<h3>Histórico de laboratório</h3>'+table([{'Horário':localtime(r['recorded']),'Placa':r['plate'],'GPS local':str(r['lat'])+', '+str(r['lon']),'km/h':r['speed'],'Ignição':'Ligada' if r['ignition']=='on' else 'Desligada','V':r['voltage'],'Comunicação':r['signal'],'Resultado':r['result']} for r in reversed(rows)],['Horário','Placa','GPS local','km/h','Ignição','V','Comunicação','Resultado'])
    else: body+='<p>Nenhum evento de laboratório para este veículo.</p>'
    body+='<button onclick="window.print()">Imprimir / Salvar PDF</button>'
    if auto: body+='<script>setTimeout(()=>location.reload(),15000)</script>'
   elif page=='vehicle_lab' and admin:
    body='<p><strong>LABORATÓRIO — SIMULAÇÃO.</strong> Não gera posições operacionais. Ignição e tensão são metadados locais, não campos GT06 confirmados. IMEI fictício fixo, seleção de veículo apenas para identificação do teste.</p><p>Para transmitir, inicie INICIAR_ACK_LAB. Sem sinal registra somente a falha local.</p>'
    if urllib.parse.parse_qs(q.query).get('msg'): body+='<p>'+e(urllib.parse.parse_qs(q.query)['msg'][0])+'</p>'
    body+='<form method="post" action="/vehicle_lab"><label>Veículo <select name="vehicle" required>'+''.join('<option value="'+str(v['id'])+'">'+e(v['name'])+' | '+e(v['plate'])+'</option>' for v in vs)+'</select></label><label>Latitude <input name="lat" type="number" step="any" value="-22.3145" required></label><label>Longitude <input name="lon" type="number" step="any" value="-49.0587" required></label><label>Velocidade km/h <input name="speed" type="number" min="0" max="140" value="25" required></label><label>Ignição <select name="ignition"><option value="on">Ligada</option><option value="off">Desligada</option></select></label><label>Tensão V <input name="voltage" type="number" min="0" max="16" step="0.1" value="13.8" required></label><label>Comunicação <select name="signal"><option value="online">Conectado</option><option value="offline">Sem sinal</option></select></label><button>Simular transmissão</button></form>'
    rows=[]
    if db_mod.is_postgres():
     try:
      with db_mod.lab_conn() as lc:
       rows=lc.execute('SELECT * FROM events ORDER BY id DESC LIMIT 50').fetchall()
     except db_mod.DB_ERRORS: pass
    else:
     labpath=root/'vehicle_lab_0148.sqlite3'
     if labpath.exists():
      with db_mod.lab_conn(labpath) as lc:
       rows=lc.execute('SELECT * FROM events ORDER BY id DESC LIMIT 50').fetchall()
    body+='<p><a href="/lab_map">Abrir monitoramento de laboratório</a></p><h3>Histórico exclusivo de laboratório</h3>'+table([{'Horário':localtime(r['recorded']),'Placa':r['plate'],'GPS':str(r['lat'])+', '+str(r['lon']),'km/h':r['speed'],'Ignição':'Ligada' if r['ignition']=='on' else 'Desligada','V':r['voltage'],'Comunicação':r['signal'],'Resultado':r['result'],'Operador':r['actor']} for r in rows],['Horário','Placa','GPS','km/h','Ignição','V','Comunicação','Resultado','Operador'])
   elif page=='capture' and admin:
    body='<p>Captura experimental TCP '+e(CAP_HOST)+':'+str(CAP_PORT)+'. Inicie CAPTURAR_J16.bat separadamente. Captura passiva sem ACK; modo ACK LAB separado e somente local. Sem posições reais. Fragmentos TCP não são mensagens validadas.</p><p>Dados isolados do banco operacional. Indicadores referentes aos últimos 2000 eventos retidos.</p>'
    rows=[]
    try:
     if db_mod.is_postgres():
      with db_mod.capture_conn() as cc:
       rows=cc.execute('SELECT recorded,peer,event,size,hex FROM capture ORDER BY id DESC LIMIT 2000').fetchall()
     else:
      cap=root/'capture_0140.sqlite3'
      if cap.exists():
       with db_mod.capture_conn(cap) as cc:
        rows=cc.execute('SELECT recorded,peer,event,size,hex FROM capture ORDER BY id DESC LIMIT 2000').fetchall()
    except db_mod.DB_ERRORS:body+='<p>Banco de captura indisponível.</p>'
    if urllib.parse.parse_qs(q.query).get('export')==['1']:
     out=io.StringIO(); w=csv.writer(out,delimiter=';'); w.writerow(['Horário de Brasília','Origem','Evento','Bytes','Hexadecimal'])
     for r in rows:w.writerow([localtime(r['recorded']),r['peer'],r['event'],r['size'],r['hex']])
     data=out.getvalue().encode('utf-8-sig'); self.send_response(200); self.send_header('Content-Type','text/csv; charset=utf-8'); self.send_header('Content-Disposition','attachment; filename=baurutrac_captura.csv'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data); return
    body+='<p><b>Conexões:</b> '+str(sum(r['event']=='Conexao' for r in rows))+' | <b>Fragmentos:</b> '+str(sum(r['event']=='Fragmento TCP nao validado' for r in rows))+' | <b>Bytes:</b> '+str(sum(r['size'] for r in rows if r['event']=='Fragmento TCP nao validado'))+' | <b>Desconexões:</b> '+str(sum(r['event']=='Desconexao' for r in rows))+'</p><p><a href="/capture">Atualizar diagnóstico</a> | <a href="/capture?export=1">Exportar CSV</a></p>'
    for r in rows[:100]:
     hx=r['hex']; hint=analyze(bytes.fromhex(hx)) if hx else '—'
     if r['event']=='Quadro GT06 candidato':
      hint,ack=decode_gt06(bytes.fromhex(hx)); hint=hint.replace('ficticio','candidato (origem nao verificada)')+(' | ACK calculado (consulte evento LAB ACK enviado): '+ack.hex(' ').upper() if ack else '')
     body+='<section style="border:1px solid #aab8c8;padding:12px;margin:8px 0;border-radius:8px"><b>'+e({'Conexao':'Conexão','Desconexao':'Desconexão','Fragmento TCP nao validado':'Fragmento TCP não validado'}.get(r['event'],r['event']))+'</b><p>'+e(localtime(r['recorded']))+' | Origem: '+e(r['peer'])+' | '+str(r['size'])+' bytes</p><p>'+e(hint)+'</p><div style="overflow-wrap:anywhere;white-space:normal;font-family:monospace">'+e(hx)+'</div></section>'
    if rows:body+='<p>ACK LAB enviados (eventos retidos): '+str(sum(r['event']=='LAB ACK enviado' for r in rows))+' | Bytes TX: '+str(sum(r['size'] for r in rows if r['event']=='LAB ACK enviado'))+'</p>'
    if not rows:body+='<p>Nenhum registro recebido.</p>'
    body+='<p>Análise experimental: quadros remontados por conexão, comprimento, terminador e CRC. Origem não autenticada; ACK somente em laboratório local explícito. Para analisar CSV remoto use ANALISAR_CSV.bat; relatório separado, sem importar posições.</p><h3>Cadastro técnico M2M</h3><p>Cadastro administrativo, não programa o equipamento. Não informe senhas, PIN ou credenciais APN neste ambiente HTTP.</p>'
    fields=[('model','Modelo / firmware'),('operator','Operadora M2M'),('iccid','ICCID'),('line','Número da linha'),('apn','APN'),('host','Destino IP / domínio'),('port','Porta de destino'),('transport','Transporte'),('protocol','Protocolo (hipótese ou confirmado)')]
    for t in ts:
     r=c.execute('SELECT * FROM tracker_technical WHERE tracker=?',(t['id'],)).fetchone(); data=json.loads(r['data']) if r else {}
     body+='<details><summary>'+e(t['name'])+' | '+e(t['plate'] or 'Sem veículo')+' | IMEI '+e(t['imei'])+'</summary><form method="post" action="/tracker_technical"><input type="hidden" name="id" value="'+str(t['id'])+'">'+''.join('<label>'+e(label)+' <input name="'+k+'" maxlength="150" value="'+e(data.get(k,''))+'"></label>' for k,label in fields)+'<button>Salvar cadastro técnico</button></form>'+('<p>Última alteração: '+e(localtime(r['recorded']))+' | '+e(r['actor'])+'</p>' if r else '')+'</details>'
    body+='<h3>Conectividade externa</h3><p>Endereço WEB local: '+e(LAN_IP)+':8788. Captura configurada: '+e(CAP_HOST)+':'+str(CAP_PORT)+'. Configuração não comprova receptor ativo nem acesso externo.</p><p>Para diagnóstico, execute DIAGNOSTICO_REDE.bat no notebook. Compare o IPv4 WAN do roteador com o IP público informado pelo provedor. CGNAT, APN privada e firewall podem impedir conexões. Não altere o roteador nesta etapa.</p>'

   elif page=='diagnostics' and admin:
    body='<p>Receptor TCP local: '+e(rx_state)+' | 127.0.0.1:'+str(RX_PORT)+' | JSON de teste, não é protocolo J16.</p><form method="post" action="/rx_test"><select name="imei">'+''.join(f'<option value="{e(t["imei"])}">{e(t["plate"])} — {e(t["imei"])}</option>' for t in ts if t['vehicle'])+'</select><button>Enviar pacote de teste</button></form>'+table(c.execute('SELECT recorded,payload,result FROM receiver_log ORDER BY id DESC LIMIT 100').fetchall(),['recorded','payload','result'])
   elif page=='print_order':
    oid=urllib.parse.parse_qs(q.query).get('id',[''])[0]
    o=c.execute('SELECT o.*,v.plate,v.model,c.name FROM work_orders o JOIN vehicles v ON v.id=o.vehicle AND v.client=o.client JOIN clients c ON c.id=o.client WHERE o.id=?'+('' if admin else ' AND o.client=?'),(int(oid),) if admin else (int(oid),u['client'])).fetchone() if oid.isdigit() else None
    if not o:return self.send('OS não encontrada',404)
    linked=c.execute('SELECT * FROM usage_sessions WHERE order_id=? AND client=? AND vehicle=? ORDER BY id',(o['id'],o['client'],o['vehicle'])).fetchall()
    details=[]
    for r in linked:
     end=r['ended'] or now().isoformat(); pts=c.execute("SELECT * FROM positions WHERE vehicle=? AND client=? AND source='SIMULADO' AND julianday(recorded)>=julianday(?) AND julianday(recorded)<=julianday(?) ORDER BY julianday(recorded),id",(r['vehicle'],r['client'],r['started'],end)).fetchall()
     pairs=[(a,b) for a,b in zip(pts,pts[1:]) if 0<(datetime.datetime.fromisoformat(b['recorded'])-datetime.datetime.fromisoformat(a['recorded'])).total_seconds()<=300]
     alerts=c.execute("SELECT COUNT(*) FROM driver_events WHERE vehicle=? AND client=? AND result!='Autorizado' AND julianday(recorded)>=julianday(?) AND julianday(recorded)<=julianday(?)",(r['vehicle'],r['client'],r['started'],end)).fetchone()[0]
     details.append({'Motorista':r['driver_name'],'Início realizado':localtime(r['started']),'Término realizado':localtime(r['ended']) if r['ended'] else 'Aberta','Minutos':round((datetime.datetime.fromisoformat(end)-datetime.datetime.fromisoformat(r['started'])).total_seconds()/60,2),'GPS km estimados':round(sum(distance(a,b) for a,b in pairs),3) if pairs else 'Sem dados suficientes','Amostras':len(pts),'Alertas de identificação':alerts})
    detail='<h3>Utilizações vinculadas (simulação)</h3>'+(table(details,['Motorista','Início realizado','Término realizado','Minutos','GPS km estimados','Amostras','Alertas de identificação']) if details else '<p>Nenhuma utilização vinculada.</p>')+'<p>Distância parcial estimada por GPS simulado; intervalos acima de 5 minutos excluídos. Alertas do veículo não implicam responsabilidade do motorista.</p>'
    params=urllib.parse.parse_qs(q.query)
    back='/orders_dashboard?'+urllib.parse.urlencode({k:params.get(k,[''])[0] for k in ('client','vehicle','driver','from','to','status')})
    current=now().astimezone(datetime.timezone(datetime.timedelta(hours=-3))).replace(tzinfo=None)
    delay=None
    if o['status'] in ('Aberta','Em execução'):
     try:
      finish=datetime.datetime.fromisoformat(o['finish'])
      if finish.tzinfo is not None:finish=finish.astimezone(datetime.timezone(datetime.timedelta(hours=-3))).replace(tzinfo=None)
      if current>finish:delay=int((current-finish).total_seconds()//60)
     except (ValueError,TypeError):pass
    state_colors={'Aberta':'#92400e','Em execução':'#1d4ed8','Concluída':'#166534','Cancelada':'#475569'}
    state='<span class="report-state" style="--state:'+state_colors.get(o['status'],'#475569')+'">'+e(o['status'])+'</span>'
    if delay is not None:
     days,rest=divmod(delay,1440); hours,minutes=divmod(rest,60)
     state+='<span class="report-state" style="--state:#b91c1c">Atrasada — '+str(days)+' d '+str(hours)+' h '+str(minutes)+' min</span>'
    toolbar='<div class="report-actions"><a href="'+e(back)+'">← Voltar ao Painel de OS</a><button onclick="window.print()">Imprimir / Salvar PDF</button></div>'
    return self.send('<article class="os-report"><div class="brand">GESTÃO DE FROTAS'+brand_for(c,o['client'])+'</div><h1>Ordem de Serviço nº '+e(o['id'])+'</h1><h2>'+e(o['name'])+'</h2><p class="issued">Emitido em '+e(localtime(now().isoformat()))+' (Brasília)</p>'+toolbar+'<div class="report-summary"><strong>Situação operacional</strong><div>'+state+'</div></div><div class="os-meta">'+''.join('<p><strong>'+label+': </strong>'+e(datetime.datetime.fromisoformat(o[k]).strftime('%d/%m/%Y %H:%M') if k in ('start','finish') else o[k])+'</p>' for k,label in [('plate','Placa'),('model','Veículo'),('driver','Motorista'),('service','Serviço'),('address','Local'),('start','Início previsto'),('finish','Término previsto')] )+'</div>'+os_details(c,o)+os_gps(c,o)+fence_report(c,o)+detail+'<p class="signatures">_____________________ Gestor &nbsp;&nbsp; _____________________ Motorista</p><button onclick="window.print()">Imprimir / Salvar PDF</button><style>@media print{button{display:none}}</style></article>')
   elif page=='orders_dashboard':
    f=urllib.parse.parse_qs(q.query); get=lambda k:f.get(k,[''])[0]
    rows=c.execute('SELECT o.*,v.plate,c.name FROM work_orders o JOIN vehicles v ON v.id=o.vehicle AND v.client=o.client JOIN clients c ON c.id=o.client'+('' if admin else ' WHERE o.client=?')+' ORDER BY o.start DESC,o.id DESC',() if admin else (u['client'],)).fetchall()
    def options(key,items,label):
     return '<select name="'+key+'"><option value="">'+label+'</option>'+''.join('<option value="'+e(k)+'"'+(' selected' if str(k)==get(key) else '')+'>'+e(n)+'</option>' for k,n in items)+'</select>'
    statuses=['Aberta','Em execução','Concluída','Cancelada','Atrasada']
    body='<p>Período pelo início previsto (inclusive). Atrasada: OS aberta ou em execução com término previsto ultrapassado, horário de Brasília.</p><form method="get" action="/orders_dashboard">'+options('client',[(r['id'],r['name']) for r in clients],'Todos os clientes')+options('vehicle',[(r['id'],r['plate']) for r in vs],'Todos os veículos')+options('driver',sorted(set((r['driver'],r['driver']) for r in rows)),'Todos os motoristas')+options('status',[(x,x) for x in statuses],'Todas as situações')+'<label>De <input type="date" name="from" value="'+e(get('from'))+'"></label><label>Até <input type="date" name="to" value="'+e(get('to'))+'"></label><button>Filtrar</button> <a href="/orders_dashboard">Limpar filtros</a></form>'
    current=now().astimezone(datetime.timezone(datetime.timedelta(hours=-3))).replace(tzinfo=None)
    def late(r):
     try:return r['status'] in ('Aberta','Em execução') and datetime.datetime.fromisoformat(r['finish'])<current
     except (ValueError,TypeError):return False
    base=[r for r in rows if all(not get(k) or get(k)==str(r[k]) for k in ('client','vehicle','driver')) and (not get('from') or r['start'][:10]>=get('from')) and (not get('to') or r['start'][:10]<=get('to'))]
    if get('from') and get('to') and get('from')>get('to'):body+='<p>Período inválido: data inicial posterior à final.</p>'; base=[]
    selected=[r for r in base if not get('status') or (late(r) if get('status')=='Atrasada' else r['status']==get('status'))]
    counts=[('Total',len(selected))]+[(x,sum(r['status']==x for r in selected)) for x in statuses[:-1]]+[('Atrasadas (subconjunto)',sum(late(r) for r in selected))]
    overview=[('Total',len(base))]+[(x,sum(r['status']==x for r in base)) for x in statuses[:-1]]+[('Atrasadas (subconjunto)',sum(late(r) for r in base))]
    def os_card(k,n):
     status='' if k=='Total' else 'Atrasada' if k.startswith('Atrasadas') else k
     url='/orders_dashboard?'+urllib.parse.urlencode({**{key:get(key) for key in ('client','vehicle','driver','from','to')},'status':status})
     return '<div class="status-stat os-stat" style="--state:'+situation_color(k)+'"><a href="'+e(url)+'"'+(' aria-current="true"' if status==get('status') else '')+'>'+e(k)+'<h2>'+str(n)+'</h2><small>Consultar ordens →</small></a><span class="os-print-stat">'+e(k)+'<h2>'+str(n)+'</h2></span></div>'
    body+='<p>Indicadores do conjunto selecionado, antes do filtro de situação. Lista: '+e(get('status') or 'Todas as situações')+' — '+str(len(selected))+' OS.</p><div class="stats os-stats">'+''.join(os_card(k,n) for k,n in overview)+'</div>'
    body+='<p>Conclusão: '+(str(round(100*counts[3][1]/len(selected),1))+'%' if selected else '—')+' do total filtrado, incluindo canceladas no denominador. Atrasadas não são somadas ao total.</p>'
    result=[{'OS':r['id'],'Cliente':r['name'],'Placa':r['plate'],'Motorista':r['driver'],'Serviço':r['service'],'Início previsto':r['start'],'Término previsto':r['finish'],'Situação':r['status'],'Atrasada':'Sim' if late(r) else 'Não','Relatório':r['id']} for r in selected]
    body+=table(result,['OS','Cliente','Placa','Motorista','Serviço','Início previsto','Término previsto','Situação','Atrasada','Relatório']) if result else '<p>Nenhuma OS encontrada.</p>'
    tz=datetime.timezone(datetime.timedelta(hours=-3))
    def delta(actual,planned):
     try:return round((datetime.datetime.fromisoformat(actual)-datetime.datetime.fromisoformat(planned).replace(tzinfo=tz)).total_seconds()/60,2)
     except (ValueError,TypeError):return None
    metrics=[]
    for r in selected:
     ev={x['action']:x['recorded'] for x in c.execute('SELECT action,recorded FROM driver_order_events WHERE order_id=?',(r['id'],))}
     a=delta(ev.get('Iniciada'),r['start']); b=delta(ev.get('Finalizada'),r['finish'])
     frow=c.execute('SELECT f.*,l.linked FROM os_fences l JOIN fences f ON f.id=l.fence WHERE l.order_id=? AND f.client=?',(r['id'],r['client'])).fetchone()
     presence='Sem cerca'; dwell=None; n=0; inside=0
     if frow:
      presence='Sem início declarado'
      if ev.get('Iniciada'):
       end=ev.get('Finalizada')
       if not end and r['status'] in ('Concluída','Cancelada'):
        closed=c.execute("SELECT recorded FROM os_audit WHERE order_id=? AND (action LIKE '%→ Concluída' OR action LIKE '%→ Cancelada') ORDER BY id DESC LIMIT 1",(r['id'],)).fetchone()
        end=closed['recorded'] if closed else None
       if end or r['status'] not in ('Concluída','Cancelada'):
        pts,events,seconds=fence_samples(c,frow,r['vehicle'],max(ev['Iniciada'],frow['linked'],key=datetime.datetime.fromisoformat),end)
        n=len(pts); inside=sum(distance(frow,x)*1000<=frow['radius'] for x in pts); dwell=round(seconds/60,2) if n else None
        presence='Amostra interna observada' if inside else ('Somente amostras externas' if n else 'Sem amostras')
       else:presence='Encerramento sem horário verificável'
     metrics.append((r,a,b,presence,dwell,n,inside))
    starts=[a for r,a,b,p,d,n,i in metrics if a is not None and r['status']!='Cancelada']; ends=[b for r,a,b,p,d,n,i in metrics if b is not None and r['status']=='Concluída']; eligible=[m for m in metrics if m[0]['status']!='Cancelada' and m[5]>0]
    def rate(num,den):return str(num)+' / '+str(den)+' ('+str(round(100*num/den,1))+'%)' if den else 'Sem dados'
    body+='<h3>Desempenho gerencial — SIMULAÇÃO</h3><p>Horários declarados pelo motorista; tolerância adotada: zero minuto. Canceladas excluídas dos indicadores abaixo. Presença significa somente amostra interna, não execução comprovada.</p><div class="stats">'+''.join('<div>'+e(k)+'<h2>'+e(v)+'</h2></div>' for k,v in [('Inícios no prazo',rate(sum(a<=0 for a in starts),len(starts))),('Conclusões no prazo',rate(sum(b<=0 for b in ends),len(ends))),('OS com amostra interna',rate(sum(m[6]>0 for m in eligible),len(eligible)))])+'</div>'
    detail=[]
    for r,a,b,p,d,n,i in metrics:
     flags=[]
     if a is not None and a>0:flags.append('Início após previsto')
     if b is not None and b>0:flags.append('Término após previsto')
     if r['status']=='Concluída' and p=='Somente amostras externas':flags.append('Concluída sem amostra interna')
     if r['status']=='Concluída' and (a is None or b is None):flags.append('Declaração incompleta')
     detail.append({'OS':r['id'],'Cliente':r['name'],'Placa':r['plate'],'Motorista':r['driver'],'Situação':r['status'],'Desvio início (min)':a if a is not None else 'Sem registro','Desvio fim (min)':b if b is not None else 'Sem registro','Presença simulada':p,'Amostras internas/total':str(i)+'/'+str(n) if n else 'Sem dados','Permanência (min)':d if d is not None else 'Sem dados','Pontos de atenção':'; '.join(flags) or '—'})
    body+=table(detail,['OS','Cliente','Placa','Motorista','Situação','Desvio início (min)','Desvio fim (min)','Presença simulada','Amostras internas/total','Permanência (min)','Pontos de atenção']) if detail else '<p>Sem dados no filtro.</p>'
    body+='<p>Desvio positivo = após previsto. Lacunas superiores a 5 minutos excluídas da permanência. Ausência de amostra interna não prova ausência física. Cerca vinculada manualmente.</p>'

    body+='<p><a href="/orders">Gerenciar ordens de serviço</a></p><button onclick="window.print()">Imprimir / Salvar PDF</button>'
   elif page=='orders':
    filters=urllib.parse.parse_qs(q.query)
    body='<p>Ordens de serviço: horários locais informados pelo gestor. Impressão pelo navegador (Ctrl+P).</p><form method="post" action="/orders"><select name="vehicle" required>'+''.join(f'<option value="{v["id"]}">{e(v["name"])} — {e(v["plate"])}</option>' for v in vs)+'</select><select name="driver_id" id="osdriver" required><option value="">Selecione motorista</option>'+''.join(f'<option data-vehicle="{v["id"]}" value="{d["id"]}">{e(d["name"])}</option>' for v in vs for d in c.execute("SELECT d.* FROM drivers d JOIN driver_permissions p ON p.driver=d.id WHERE d.client=? AND d.active=1 AND p.vehicle=? AND p.ended IS NULL ORDER BY d.name",(v['client'],v['id'])))+'</select><input name="service" placeholder="Serviço" required maxlength="500"><input name="address" placeholder="Endereço / local" required maxlength="500"><label>Início <input type="datetime-local" name="start" required></label><label>Término previsto <input type="datetime-local" name="finish" required></label><button>Criar OS</button></form>'
    body+="""<script>const f=document.querySelector('form[action="/orders"]'),v=f.elements.vehicle,d=f.elements.driver_id,opts=Array.from(d.options).slice(1);function refresh(){d.replaceChildren(new Option('Selecione motorista',''));for(const o of opts)if(o.dataset.vehicle===v.value)d.append(o.cloneNode(true));}v.addEventListener('change',refresh);refresh();</script>"""
    if filters.get('msg'): body='<p><strong>'+e(filters['msg'][0])+'</strong></p>'+body
    orders=c.execute('SELECT o.*,v.plate,c.name FROM work_orders o JOIN vehicles v ON v.id=o.vehicle AND v.client=o.client JOIN clients c ON c.id=o.client'+('' if admin else ' WHERE o.client=?')+' ORDER BY o.id DESC',() if admin else (u['client'],)).fetchall()
    get=lambda k:filters.get(k,[''])[0]
    current=now().astimezone(datetime.timezone(datetime.timedelta(hours=-3))).replace(tzinfo=None)
    def late(o):
     try:return o['status'] in ('Aberta','Em execução') and datetime.datetime.fromisoformat(o['finish'])<current
     except (ValueError,TypeError):return False
    def osfilter(key,items,label):return '<select name="'+key+'"><option value="">'+label+'</option>'+''.join('<option value="'+e(k)+'"'+(' selected' if str(k)==get(key) else '')+'>'+e(n)+'</option>' for k,n in items)+'</select>'
    body+='<p><a href="/">Voltar ao painel gerencial</a></p><form method="get" action="/orders"><input name="number" placeholder="Número da OS" value="'+e(get('number'))+'">'+osfilter('client',[(r['id'],r['name']) for r in clients],'Todos os clientes')+osfilter('vehicle',[(v['id'],v['plate']) for v in vs],'Todos os veículos')+osfilter('status',[(x,x) for x in ('Aberta','Em execução','Concluída','Cancelada','Atrasada')],'Todas as situações')+'<button>Filtrar</button> <a href="/orders">Limpar filtros</a></form>'
    orders=[o for o in orders if (not get('number') or str(o['id'])==get('number').lstrip('#')) and all(not get(k) or str(o[k])==get(k) for k in ('client','vehicle')) and (not get('status') or (late(o) if get('status')=='Atrasada' else o['status']==get('status')))]
    try: pg=max(1,int(get('p') or 1))
    except ValueError:pg=1
    total=len(orders); pages=max(1,(total+19)//20);pg=min(pg,pages)
    body+='<p>'+e(total)+' OS encontradas | Página '+e(pg)+' de '+e(pages)+'</p>'
    def page_link(n,label):return '<a href="/orders?'+e(urllib.parse.urlencode(dict(number=get('number'),client=get('client'),vehicle=get('vehicle'),status=get('status'),p=n)))+'">'+label+'</a>'
    body+='<p>'+ (page_link(pg-1,'Anterior') if pg>1 else '')+' '+(page_link(pg+1,'Próxima') if pg<pages else '')+'</p>'
    for o in orders[(pg-1)*20:pg*20]:
     body+='<details class="order-card" id="os-'+e(o['id'])+'"'+(' open' if get('focus')==str(o['id']) else '')+'><summary><strong>OS #'+e(o['id'])+'</strong> · '+situation_badge(o['status'])+(' · '+situation_badge('Atrasada') if late(o) else '')+' · '+e(o['plate'])+' · '+e(o['driver'])+' · '+e(o['service'])+' <span class="detail-hint">Ver detalhes</span></summary>'
     ev=c.execute('SELECT * FROM driver_order_events WHERE order_id=? ORDER BY id',(o['id'],)).fetchall()
     if ev: body+='<p>Histórico do motorista — OS '+str(o['id'])+': '+ ' | '.join(e(r['action'])+' '+e(localtime(r['recorded'])) for r in ev)+'</p>'

     body+='<section style="background:white;padding:12px;margin:12px 0"><h3>OS '+e(o['id'])+' — '+e(o['status'])+'</h3>'+table([o],['name','plate','driver','service','address','start','finish'])
     if o['status'] in ('Aberta','Em execução'):
      body+='<form method="post" action="/order_status"><input type="hidden" name="id" value="'+e(o['id'])+'"><select name="status">'+(' <option>Em execução</option>' if o['status']=='Aberta' else '')+'<option>Concluída</option><option>Cancelada</option></select><button>Atualizar situação</button></form>'
     body+=os_details(c,o)+fence_report(c,o)
     if o['status']=='Aberta' and not c.execute('SELECT 1 FROM os_fences WHERE order_id=?',(o['id'],)).fetchone():
      fo=''.join('<option value="'+e(f['id'])+'">'+e(f['name'])+'</option>' for f in c.execute('SELECT * FROM fences WHERE client=? AND archived IS NULL',(o['client'],)))
      if fo:body+='<form method="post" action="/fence_link"><input type="hidden" name="order" value="'+e(o['id'])+'"><select name="fence">'+fo+'</select><button>Vincular cerca à OS</button></form>'
     body+='<a style="display:inline-block;padding:12px;background:#17664b;color:white;border-radius:5px" href="/print_order?id='+e(o['id'])+'" target="_blank">Relatório individual / PDF</a></section></details>'
   else:body='<p>Modulo previsto para proxima versao.</p>'
   if admin and page in ('dashboard','alerts'): body+=doc_summary(c,int(cf) if page=='dashboard' and cf.isdigit() else None)+'<p><a href="/driver_docs">Consultar vencimentos</a></p>'
   if admin and page in ('dashboard','alerts'): body+=vehicle_doc_summary(c,int(cf) if page=='dashboard' and cf.isdigit() else None)+'<p><a href="/vehicle_docs">Consultar documentação dos veículos</a></p>'
   if not admin:
    policy=module_policy(c,u); body=manager_view(body,policy)
    if page=='orders':
     level=3 if policy is None else policy.get('orders',0)
     body='<p class="permission-note">'+{1:'Somente consulta: criação e alterações não autorizadas.',2:'Consulta e criação de OS: alterações não autorizadas.',3:'Consulta, criação e atualização de OS autorizadas.'}.get(level,'')+'</p>'+body
   links=[('dashboard','Painel gerencial'),('monitor','Monitoramento'),('clients','Clientes'),('vehicles','Veiculos'),('trackers','Rastreadores / chips'),('drivers','Motoristas'),('ibuttons','iButtons'),('permissions','Autorizações'),('identification','Identificação'),('usage','Utilização'),('history','Historico'),('reports','Relatorios'),('central_alerts','Central de alertas'),('alerts','Alertas'),('fences','Cercas eletrônicas'),('orders','Ordens de serviço'),('orders_dashboard','Painel de OS'),('maintenance','Manutenção preventiva'),('repairs','Manutenção corretiva'),('availability','Disponibilidade da frota'),('reservations','Agendamento e reservas'),('fuel','Abastecimento'),('finance','Gestão financeira'),('inspections','Checklist veicular')]+([('conversations','Mensagens dos motoristas'),('notices','Comunicados do gestor'),('vehicle_requests','Solicitações de veículos'),('vehicle_docs','Documentação de veículos'),('driver_docs','Documentação de motoristas'),('users','Usuários'),('driver_accounts','Acesso motoristas'),('diagnostics','Diagnóstico TCP'),('capture','Comunicação de rastreadores'),('vehicle_lab','Simulador de rastreadores'),('lab_map','Monitoramento de laboratório'),('os_demo','Demonstração de OS'),('fleet_demo','Simulador automático de frota'),('alert_demo','Demonstração de alertas'),('docs_demo','Demonstração documental'),('maintenance_demo','Demonstração de manutenção')] if admin else []); groups=[('Visão geral',('dashboard','monitor','central_alerts','alerts')),('Operação',('orders','orders_dashboard','availability','reservations','vehicle_requests','usage','inspections','fences','identification')),('Comunicação',('conversations','notices','capture')),('Custos e manutenção',('maintenance','repairs','fuel','finance')),('Relatórios',('reports','history')),('Cadastros e documentação',('clients','vehicles','trackers','drivers','ibuttons','permissions','vehicle_docs','driver_docs')),('Administração',('users','driver_accounts','diagnostics','vehicle_lab','lab_map','os_demo','fleet_demo','alert_demo','docs_demo','maintenance_demo'))]; linkmap=dict(links); linkmap={k:v for k,v in linkmap.items() if admin or allowed_page(module_policy(c,u),k)}; navhtml=''.join('<details'+(' open' if page in keys or title=='Visão geral' else '')+'><summary>'+e(title)+'</summary>'+''.join('<a href="/'+k+'"'+(' aria-current="page"' if k==page else '')+'>'+e(linkmap[k])+'</a>' for k in keys if k in linkmap)+'</details>' for title,keys in groups if any(k in linkmap for k in keys)); self.send('<main><div class="mobile-menu"><button type="button" aria-expanded="false" aria-controls="main-nav" onclick="const n=document.getElementById(\'main-nav\');const opened=n.classList.toggle(\'mobile-open\');this.setAttribute(\'aria-expanded\',opened);this.textContent=opened?\'Fechar menu\':\'☰ Menu de navegação\';">☰ Menu de navegação</button></div><nav id="main-nav">'+navhtml+'</nav><article>'+('' if page=='dashboard' else '<div class="report-nav"><a href="/dashboard">← Painel gerencial</a></div>')+'<p>Usuario: '+e(u['name'])+'</p><form method="post" action="/logout"><button>Sair</button></form><h2>'+e(dict(links+[('report_orders','Relatório de Ordens de Serviço'),('report_offline','Relatório de comunicação'),('report_fences','Relatório de cercas eletrônicas')]).get(page,page))+'</h2>'+body+'</article></main>')
 def do_POST(self):
  _host=self.headers.get('Host','')
  if not self.valid_host() or self.headers.get('Origin') not in (None,'http://'+_host,'https://'+_host):return self.send('Origem invalida',403)
  try:
   n=int(self.headers.get('Content-Length',0)); assert 0<n<=(2200000 if self.path in ('/driver_evidence','/inspection_add','/conversation_new','/conversation_reply','/client_branding') else 16000) or self.path in ('/logout','/simulate'); d={k:v[0].strip() for k,v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()}; p=self.path
   is_https=TRUST_PROXY and self.headers.get('X-Forwarded-Proto','').split(',')[0].strip().lower()=='https'
   with conn() as c:
    u=self.user(c)
    if p=='/login':
     if not c.execute('SELECT 1 FROM users').fetchone():
      assert self.client_address[0]=='127.0.0.1' or ALLOW_REMOTE_SETUP
      assert len(d['password'])>=10; salt=secrets.token_hex(16); c.execute('INSERT INTO users(name,salt,hash) VALUES(?,?,?)',(d['name'],salt,pw(d['password'],salt)))
     u=c.execute('SELECT * FROM users WHERE name=?',(d['name'],)).fetchone(); assert u and u['active'] and hmac.compare_digest(u['hash'],pw(d['password'],u['salt'])); user_audit(c,u['name'],u['name'],'Login bem-sucedido'); token=secrets.token_urlsafe(32); c.execute('INSERT INTO user_sessions(token,user_id,created) VALUES(?,?,?) ON CONFLICT(token) DO UPDATE SET user_id=excluded.user_id,created=excluded.created',(token,u['id'],now().isoformat())); c.commit(); sessions[token]=u['id']; return self.redirect('/','bt='+token+'; HttpOnly; SameSite=Strict; Path=/'+('; Secure' if is_https else ''))
    if p=='/logout':
     token=_cookie_token(self.headers.get('Cookie',''))
     sessions.pop(token,None)
     if token: c.execute('DELETE FROM user_sessions WHERE token=?',(token,))
     c.commit(); return self.redirect('/','bt=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/'+('; Secure' if is_https else ''))
    if p=='/maint_odo':
     def fail(message,status=400):
      return self.send('<article><h2>Odômetro não registrado</h2><p>'+e(message)+'</p><a href="/maintenance">Voltar à manutenção</a></article>',status)
     if not u:return fail('Sessão expirada. Entre novamente.',401)
     if u['client'] is not None or driver_account(c,u):return fail('Registro manual exclusivo da administração central.',403)
     raw_id=d.get('vehicle',''); raw_km=d.get('km','')
     if not re.fullmatch(r'[0-9]{1,18}',raw_id):return fail('Selecione um veículo válido.')
     if not re.fullmatch(r'[0-9]{1,8}',raw_km):return fail('Informe o odômetro em quilômetros inteiros, sem pontos ou vírgulas.')
     vid,km=int(raw_id),int(raw_km)
     if not 0<=km<=10000000:return fail('Odômetro fora do intervalo de 0 a 10.000.000 km.')
     try:
      c.execute('BEGIN IMMEDIATE')
      v=c.execute('SELECT * FROM vehicles WHERE id=?',(vid,)).fetchone()
      if not v:return fail('Veículo não encontrado. Atualize a página.',404)
      od=c.execute('SELECT * FROM maint_odometer WHERE vehicle=?',(vid,)).fetchone()
      if od and km<od['km']:return fail(f"Veículo {v['plate']}: valor informado {km} km inferior ao último registro de {od['km']} km. Confira o histórico e o odômetro físico.")
      c.execute('INSERT INTO maint_odometer(vehicle,km,recorded,actor) VALUES(?,?,?,?) ON CONFLICT(vehicle) DO UPDATE SET km=excluded.km,recorded=excluded.recorded,actor=excluded.actor',(vid,km,now().isoformat(),u['name']))
      c.commit()
     except db_mod.DB_ERRORS as exc:
      c.rollback(); self.log_error('maint_odo: %s',exc)
      return fail('Falha de gravação no banco de dados. Nenhuma alteração confirmada. Consulte o administrador técnico.',503)
     return self.redirect('/maintenance?'+urllib.parse.urlencode({'vehicle':vid,'msg':f"Odômetro de {v['plate']} registrado: {km} km."}))
    assert u
    da=driver_account(c,u)
    if p in ('/finance_expense','/finance_hours'):
     if da or u['client'] is not None:return self.send('Acesso não autorizado',403)
     try: finance.post(c,u,p,d)
     except (ValueError,AssertionError,ArithmeticError,*db_mod.DB_ERRORS,KeyError) as ex:
      c.rollback();return self.send('Registro não realizado: '+e(str(ex))+' <a href="/finance">Voltar</a>',400)
     return self.redirect('/finance')
    if p=='/vehicle_lab':
     if da or u['client'] is not None:return self.send('Acesso não autorizado',403)
     v=c.execute('SELECT * FROM vehicles WHERE id=?',(int(d['vehicle']),)).fetchone(); assert v
     try: result=lab_store(root/'vehicle_lab_0148.sqlite3',v['id'],v['plate'],u['name'],float(d['lat']),float(d['lon']),int(d['speed']),d['ignition'],float(d['voltage']),d['signal'])
     except (OSError,ValueError) as ex: result='Teste não concluído: '+str(ex)
     return self.redirect('/vehicle_lab?'+urllib.parse.urlencode({'msg':result}))
    if p=='/tracker_technical':
     if da or u['client'] is not None:return self.send('Acesso não autorizado',403)
     ident=int(d['id']); assert c.execute('SELECT 1 FROM trackers WHERE id=?',(ident,)).fetchone()
     data={k:d.get(k,'') for k in ('model','operator','iccid','line','apn','host','port','transport','protocol')}; assert all(len(v)<=150 for v in data.values())
     assert not data['port'] or (data['port'].isdigit() and 1<=int(data['port'])<=65535)
     assert not data['iccid'] or (data['iccid'].isascii() and data['iccid'].isdigit() and 18<=len(data['iccid'])<=22)
     c.execute('INSERT INTO tracker_technical VALUES(?,?,?,?) ON CONFLICT(tracker) DO UPDATE SET data=excluded.data,actor=excluded.actor,recorded=excluded.recorded',(ident,json.dumps(data,ensure_ascii=False),u['name'],now().isoformat())); c.commit(); return self.redirect('/capture')
    if p=='/user_permissions':
     if da or u['client'] is not None:return self.send('Acesso não autorizado. <a href="/">Voltar</a>',403)
     uid=int(d['id']); assert permission_editor(c,uid)
     policy={k:int(d[k]) for k in MODULES if k not in ('docs','communication')}
     assert all(v in ((0,1,2,3) if k=='orders' else (0,1)) for k,v in policy.items())
     target=c.execute('SELECT name FROM users WHERE id=?',(uid,)).fetchone()
     c.execute('INSERT INTO user_module_permissions VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET data=excluded.data',(uid,json.dumps(policy)))
     user_audit(c,u['name'],target['name'],'Permissões alteradas: '+json.dumps(policy,ensure_ascii=False));c.commit();revoke_user(uid,c);return self.redirect('/users')
    if not da and u['client'] is not None:
     policy=module_policy(c,u)
     if not manager_can_post(policy,p):return self.send('Acesso não autorizado. <a href="/">Voltar</a>',403)
    if p=='/user_manage':
     if da or u['client'] is not None:return self.send('Acesso não autorizado. <a href="/">Voltar</a>',403)
     target=c.execute('SELECT * FROM users WHERE id=? AND client IS NOT NULL',(int(d['id']),)).fetchone(); assert target
     action=d['action']; assert action in ('reset','disable','enable')
     if action=='reset':
      assert 10<=len(d['password'])<=256; salt=secrets.token_hex(16);c.execute('UPDATE users SET salt=?,hash=? WHERE id=?',(salt,pw(d['password'],salt),target['id']))
     else:c.execute('UPDATE users SET active=? WHERE id=?',(int(action=='enable'),target['id']))
     user_audit(c,u['name'],target['name'],{'reset':'Senha redefinida','disable':'Conta desativada','enable':'Conta ativada'}[action]);c.commit();revoke_user(target['id'],c);return self.redirect('/users')
    if p=='/client_branding':
     assert not da and u['client'] is None,'Acesso exclusivo do administrador.'
     cid=int(d['client']); assert c.execute('SELECT 1 FROM clients WHERE id=?',(cid,)).fetchone()
     label=d.get('label',''); assert len(label)<=120
     old=c.execute('SELECT logo FROM client_branding WHERE client=?',(cid,)).fetchone(); logo=old['logo'] if old else ''
     if d.get('remove'):logo=''
     elif d.get('logo'):
      raw=base64.b64decode(d['logo'],validate=True); assert len(raw)<=500000 and raw.startswith(b'\x89PNG\r\n\x1a\n') and raw[12:16]==b'IHDR' and len(raw)>=33
      assert 0<int.from_bytes(raw[16:20],'big')<=2048 and 0<int.from_bytes(raw[20:24],'big')<=2048
      logo=base64.b64encode(raw).decode('ascii')
     c.execute('INSERT INTO client_branding(client,label,logo) VALUES(?,?,?) ON CONFLICT(client) DO UPDATE SET label=excluded.label,logo=excluded.logo',(cid,label,logo));c.commit();return self.redirect('/clients')
    if p in ('/conversation_new','/conversation_reply','/conversation_read'):
     assert (da and da['active']) or (not da and u['client'] is None),'Acesso negado.'
     side='driver' if da else 'manager'
     if p=='/conversation_new':
      assert da,'Somente motorista inicia conversa.'
      vid=int(d['vehicle']) if d.get('vehicle') else None; oid=int(d['order_id']) if d.get('order_id') else None
      if vid:assert c.execute('SELECT 1 FROM vehicles v JOIN driver_permissions p ON p.vehicle=v.id WHERE v.id=? AND v.client=? AND p.driver=? AND p.ended IS NULL',(vid,da['client'],da['id'])).fetchone(),'Veículo não autorizado.'
      if oid:
       o=c.execute('SELECT * FROM work_orders WHERE id=? AND client=? AND driver_id=?',(oid,da['client'],da['id'])).fetchone();assert o and (not vid or vid==o['vehicle']),'OS incompatível.';vid=o['vehicle']
      assert 0<len(d['title'])<=120 and d['priority'] in ('Normal','Importante','Urgente') and d['category'] in ('Operacional','Mecânica','Administrativa','Acidente ou ocorrência')
      tid=c.execute('INSERT INTO conversations(client,driver,vehicle,order_id,category,priority,title) VALUES(?,?,?,?,?,?,?)',(da['client'],da['id'],vid,oid,d['category'],d['priority'],d['title'])).lastrowid
     else:
      mid=int(d['id']); m=c.execute('SELECT * FROM conversation_messages WHERE id=?',(mid,)).fetchone() if p=='/conversation_read' else None
      if p=='/conversation_read':assert m and m['side']!=side,'Mensagem inválida.'
      tid=m['thread'] if m else mid
      t=c.execute('SELECT * FROM conversations WHERE id=?',(tid,)).fetchone();assert t and (not da or (t['driver']==da['id'] and t['client']==da['client'])),'Acesso negado.'
      if m:
       c.execute('UPDATE conversation_messages SET read_at=COALESCE(read_at,?) WHERE id=?',(now().isoformat(),mid));c.commit();return self.redirect('/conversations')
     msg=d.get('message','');assert 0<len(msg)<=2000
     raw=d.get('photo','');photo=base64.b64decode(raw,validate=True) if raw else None;assert not photo or (len(photo)<=1050000 and photo.startswith(b'\xff\xd8\xff') and photo.endswith(b'\xff\xd9')),'Foto inválida.'
     c.execute('INSERT INTO conversation_messages(thread,side,actor,message,photo,created) VALUES(?,?,?,?,?,?)',(tid,side,u['name'],msg,photo,now().isoformat()));c.commit();return self.redirect('/conversations')
    if p=='/notice_send':
     assert not da and u['client'] is None,'Acesso exclusivo do administrador.'
     target=d['target']; assert target[0] in ('c','d') and target[1:].isdigit()
     rows=c.execute('SELECT * FROM drivers WHERE active=1 AND '+('client' if target[0]=='c' else 'id')+'=?',(int(target[1:]),)).fetchall();assert rows,'Nenhum destinatário ativo.'
     assert 0<len(d['title'])<=120 and 0<len(d['message'])<=2000 and d['priority'] in ('Normal','Importante','Urgente','Alta')
     oid=d.get('order_id',''); oid=int(oid) if oid else None
     if oid is not None: assert c.execute('SELECT 1 FROM work_orders WHERE id=? AND client=?',(oid,rows[0]['client'])).fetchone(),'OS inexistente ou de outro cliente.'
     nid=c.execute('INSERT INTO notices(client,title,message,priority,actor,created,order_id) VALUES(?,?,?,?,?,?,?)',(rows[0]['client'],d['title'],d['message'],d['priority'],u['name'],now().isoformat(),oid)).lastrowid
     c.executemany('INSERT INTO notice_recipients(notice,driver) VALUES(?,?)',[(nid,r['id']) for r in rows]);c.commit();return self.redirect('/notices')
    if p=='/notice_read':
     assert da and da['active'],'Acesso exclusivo do motorista.'
     c.execute('UPDATE notice_recipients SET read_at=COALESCE(read_at,?) WHERE notice=? AND driver=? AND EXISTS(SELECT 1 FROM notices WHERE id=? AND client=?)',(now().isoformat(),int(d['id']),da['id'],int(d['id']),da['client']));c.commit();return self.redirect('/notices')
    if p=='/trip_record':
     assert da and da['active'],'Acesso exclusivo do motorista.'
     c.execute('BEGIN IMMEDIATE')
     r=c.execute('SELECT * FROM reservations WHERE id=? AND driver=? AND client=?',(int(d['id']),da['id'],da['client'])).fetchone();assert r,'Reserva não encontrada.'
     v=c.execute('SELECT * FROM vehicles WHERE id=? AND client=?',(r['vehicle'],r['client'])).fetchone();assert v
     t=c.execute('SELECT t.*,u.ended,a.km initial FROM reservation_trips t JOIN usage_sessions u ON u.id=t.usage JOIN inspections a ON a.id=t.departure WHERE t.reservation=?',(r['id'],)).fetchone()
     model=d['model'];assert model in CHECK_MODELS
     items={k:d.get('check_'+k,'') for k in CHECK_MODELS[model]};assert all(x in ('Conforme','Não conforme','Não aplicável') for x in items.values()),'Preencha todos os itens do modelo selecionado.'
     km=int(d['km']);note=d.get('note','');assert 0<=km<=9999999 and len(note)<=2000
     bad='Não conforme' in items.values();assert not bad or note,'Descreva a não conformidade.'
     old=c.execute('SELECT km FROM maint_odometer WHERE vehicle=?',(v['id'],)).fetchone();assert not old or km>=old['km'],'Odômetro inferior ao último registro.'
     stamp=now().isoformat()
     if not t:
      assert r['status']=='Reservada','Reserva não disponível.'
      request_permission(c,v,da)
      assert availability(c,v)[0]=='Sem restrição registrada','Veículo com restrição atual.'
      assert not c.execute('SELECT 1 FROM usage_sessions WHERE driver=? AND ended IS NULL',(da['id'],)).fetchone(),'Motorista em utilização.'
      assert not c.execute("SELECT 1 FROM reservations WHERE id<>? AND status='Reservada' AND (vehicle=? OR driver=?) AND start<=? AND finish>?",(r['id'],v['id'],da['id'],(now()-datetime.timedelta(hours=3)).replace(tzinfo=None).isoformat(),(now()-datetime.timedelta(hours=3)).replace(tzinfo=None).isoformat())).fetchone(),'Outra reserva vigente.'
      assert not bad,'Checklist de saída não conforme: registre a ocorrência no módulo Checklist e solicite avaliação do gestor.'
      assert pickup_allowed(r),'Retirada fora do período autorizado (Brasília).'
      uid=c.execute('INSERT INTO usage_sessions(client,vehicle,driver,driver_name,code,started,opened_by) VALUES(?,?,?,?,?,?,?)',(r['client'],v['id'],da['id'],da['name'],'RESERVA-TESTE',stamp,u['name'])).lastrowid
     else:
      assert not t['arrival'] and not t['ended'] and r['status']=='Em utilização','Utilização não está aberta.'
      assert km>=t['initial'],'Odômetro final inferior ao inicial.'
      assert model==c.execute('SELECT model FROM inspections WHERE id=?',(t['departure'],)).fetchone()['model'],'Categoria deve ser igual à do checklist de saída.'
     iid=c.execute('INSERT INTO inspections(client,vehicle,driver,kind,model,km,items,note,recorded,actor) VALUES(?,?,?,?,?,?,?,?,?,?)',(r['client'],v['id'],da['id'],'Retorno' if t else 'Saída',model,km,json.dumps(items,ensure_ascii=False),note,stamp,u['name'])).lastrowid
     c.execute('INSERT INTO maint_odometer(vehicle,km,recorded,actor) VALUES(?,?,?,?) ON CONFLICT(vehicle) DO UPDATE SET km=excluded.km,recorded=excluded.recorded,actor=excluded.actor',(v['id'],km,stamp,u['name']))
     if t:
      c.execute('UPDATE usage_sessions SET ended=?,closed_by=? WHERE id=?',(stamp,u['name'],t['usage']));c.execute('UPDATE reservation_trips SET arrival=? WHERE reservation=?',(iid,r['id']));state='Concluída'
     else:
      c.execute('INSERT INTO reservation_trips(reservation,usage,departure) VALUES(?,?,?)',(r['id'],uid,iid));state='Em utilização'
     c.execute('UPDATE reservations SET status=? WHERE id=?',(state,r['id']));c.commit();return self.redirect('/vehicle_requests')
    if p in ('/request_add','/request_cancel','/request_decide'):
     c.execute('BEGIN IMMEDIATE')
     if p=='/request_add':
      assert da and da['active']
      v=c.execute('SELECT * FROM vehicles WHERE id=?',(int(d['vehicle']),)).fetchone();request_permission(c,v,da)
      a,b=request_period(d);assert 0<len(d['purpose'])<=500 and 0<len(d['destination'])<=500
      assert not c.execute("SELECT 1 FROM vehicle_requests WHERE driver=? AND vehicle=? AND start=? AND finish=? AND status='Pendente'",(da['id'],v['id'],a,b)).fetchone(),'Solicitação pendente duplicada.'
      c.execute('INSERT INTO vehicle_requests(client,vehicle,driver,start,finish,purpose,destination,created,actor) VALUES(?,?,?,?,?,?,?,?,?)',(da['client'],v['id'],da['id'],a,b,d['purpose'],d['destination'],now().isoformat(),u['name']))
     else:
      r=c.execute("SELECT * FROM vehicle_requests WHERE id=? AND status='Pendente'",(int(d['id']),)).fetchone();assert r,'Solicitação não está pendente.'
      if p=='/request_cancel':
       assert da and da['active'] and da['id']==r['driver'] and da['client']==r['client'];status='Cancelada';reason='Cancelada pelo solicitante';rid=None
      else:
       assert not da and u['client'] is None
       reason=d.get('reason','');assert len(reason)<=500;rid=None
       if d['decision']=='reject':assert reason,'Informe o motivo da recusa.';status='Recusada'
       else:
        assert d['decision']=='approve' and d.get('review')=='1','Confirme a conferência documental.'
        v=c.execute('SELECT * FROM vehicles WHERE id=? AND client=?',(r['vehicle'],r['client'])).fetchone();dr=c.execute('SELECT * FROM drivers WHERE id=? AND client=?',(r['driver'],r['client'])).fetchone()
        a,b=request_period(r);request_checks(c,v,dr,a,b)
        assert reason,'Registre a conferência documental e a justificativa da aprovação.'
        rid=c.execute('INSERT INTO reservations(client,vehicle,driver,start,finish,purpose,actor,created) VALUES(?,?,?,?,?,?,?,?)',(r['client'],r['vehicle'],r['driver'],a,b,r['purpose']+' — '+r['destination'],u['name'],now().isoformat())).lastrowid;status='Autorizada'
      c.execute('UPDATE vehicle_requests SET status=?,decided=?,manager=?,reason=?,reservation=? WHERE id=?',(status,now().isoformat(),u['name'],reason,rid,r['id']))
     c.commit();return self.redirect('/vehicle_requests')
    if p in ('/reservation_add','/reservation_cancel'):
     assert not da and u['client'] is None
     c.execute('BEGIN IMMEDIATE')
     if p=='/reservation_add':
      v=c.execute('SELECT * FROM vehicles WHERE id=?',(int(d['vehicle']),)).fetchone(); assert v
      dr=c.execute('SELECT * FROM drivers WHERE id=? AND client=? AND active=1',(int(d['driver']),v['client'])).fetchone(); assert dr,'Motorista de outro cliente ou inativo.'
      if not c.execute('SELECT 1 FROM driver_permissions WHERE driver=? AND vehicle=? AND ended IS NULL',(dr['id'],v['id'])).fetchone(): raise AssertionError('Motorista sem autorização vigente para este veículo.')
      a,b=[datetime.datetime.fromisoformat(d[k]) for k in ('start','finish')]; assert a.tzinfo is None and b.tzinfo is None and a<b and a>=now().replace(tzinfo=None)-datetime.timedelta(hours=3),'Período inválido ou início no passado.'
      a,b=a.isoformat(timespec='seconds'),b.isoformat(timespec='seconds'); assert 0<len(d['purpose'])<=500
      assert availability(c,v)[0]=='Sem restrição registrada','Veículo com restrição ou utilização atual; confira a disponibilidade.'
      assert not c.execute("SELECT 1 FROM reservations WHERE status='Reservada' AND vehicle=? AND start<? AND finish>?",(v['id'],b,a)).fetchone(),'Conflito com reserva do veículo.'
      assert not c.execute("SELECT 1 FROM reservations WHERE status='Reservada' AND driver=? AND start<? AND finish>?",(dr['id'],b,a)).fetchone(),'Conflito com reserva do motorista.'
      assert not c.execute("SELECT 1 FROM work_orders WHERE client=? AND (vehicle=? OR driver_id=?) AND status IN ('Aberta','Em execução') AND datetime(start)<datetime(?) AND datetime(finish)>datetime(?)",(v['client'],v['id'],dr['id'],b,a)).fetchone(),'Conflito com ordem de serviço existente.'
      c.execute('INSERT INTO reservations(client,vehicle,driver,start,finish,purpose,actor,created) VALUES(?,?,?,?,?,?,?,?)',(v['client'],v['id'],dr['id'],a,b,d['purpose'],u['name'],now().isoformat()))
     else:
      assert 0<len(d['reason'])<=500
      assert c.execute("UPDATE reservations SET status='Cancelada',cancelled_by=?,cancelled_at=?,cancel_reason=? WHERE id=? AND status='Reservada'",(u['name'],now().isoformat(),d['reason'],int(d['id']))).rowcount==1
     c.commit();return self.redirect('/reservations')
    if p=='/availability_set':
     assert not da and u['client'] is None
     assert d['state'] in ('Indisponível administrativamente','Em manutenção preventiva','Liberar restrição') and 0<len(d['note'])<=500
     assert c.execute('SELECT 1 FROM vehicles WHERE id=?',(int(d['vehicle']),)).fetchone()
     c.execute('INSERT INTO availability_events(vehicle,state,note,actor,recorded) VALUES(?,?,?,?,?)',(int(d['vehicle']),d['state'],d['note'],u['name'],now().isoformat()))
     return self.redirect('/availability')
    if p in ('/repair_shop','/repair_add','/repair_start','/repair_close'):
     assert not da and u['client'] is None
     c.execute('BEGIN IMMEDIATE')
     if p=='/repair_shop':
      assert 0<len(d['name'])<=150 and len(d.get('contact',''))<=150
      c.execute('INSERT INTO repair_shops(client,name,contact) VALUES(?,?,?)',(int(d['client']),d['name'],d.get('contact','')))
     elif p=='/repair_add':
      v=c.execute('SELECT * FROM vehicles WHERE id=?',(int(d['vehicle']),)).fetchone(); assert v
      i=int(d['inspection']) if d.get('inspection') else None; sh=int(d['shop']) if d.get('shop') else None
      if i:
       ins=c.execute('SELECT * FROM inspections WHERE id=? AND vehicle=? AND client=?',(i,v['id'],v['client'])).fetchone(); assert ins and 'Não conforme' in json.loads(ins['items']).values()
      if sh:assert c.execute('SELECT 1 FROM repair_shops WHERE id=? AND client=?',(sh,v['client'])).fetchone()
      assert d['priority'] in ('Normal','Alta','Crítica') and 0<len(d['defect'])<=500 and 0<len(d['responsible'])<=150
      datetime.date.fromisoformat(d['due'])
      c.execute('INSERT INTO repairs(vehicle,inspection,shop,defect,priority,due,responsible,created,actor) VALUES(?,?,?,?,?,?,?,?,?)',(v['id'],i,sh,d['defect'],d['priority'],d['due'],d['responsible'],now().isoformat(),u['name']))
     else:
      r=c.execute('SELECT * FROM repairs WHERE id=?',(int(d['id']),)).fetchone(); assert r
      if p=='/repair_start':
       assert r['status']=='Aberta'; c.execute("UPDATE repairs SET status='Em execução' WHERE id=?",(r['id'],))
      else:
       assert r['status']=='Em execução' and 0<len(d['note'])<=1000
       from decimal import Decimal, InvalidOperation
       try: parts,labor=[int(Decimal(d[k])*100) for k in ('parts','labor')]
       except (InvalidOperation,OverflowError):raise ValueError()
       assert 0<=parts<=100000000 and 0<=labor<=100000000
       c.execute("UPDATE repairs SET status='Concluída',done_date=?,parts=?,labor=?,note=?,closed_by=? WHERE id=?",(maint_today().isoformat(),parts,labor,d['note'],u['name'],r['id']))
       if r['inspection']:c.execute('UPDATE inspections SET resolved=? WHERE id=? AND resolved IS NULL',(localtime(now().isoformat())+' — '+u['name'],r['inspection']))
     c.commit();return self.redirect('/repairs')
    if p=='/inspection_add':
     assert (da and da['active']) or (not da and u['client'] is None)
     c.execute('BEGIN IMMEDIATE'); v=c.execute('SELECT * FROM vehicles WHERE id=?',(int(d['vehicle']),)).fetchone(); dr=c.execute('SELECT * FROM drivers WHERE id=? AND active=1',(int(d['driver']),)).fetchone(); assert v and dr and v['client']==dr['client']
     if da:assert dr['id']==da['id'] and v['client']==da['client'] and c.execute('SELECT 1 FROM driver_permissions WHERE driver=? AND vehicle=? AND ended IS NULL',(dr['id'],v['id'])).fetchone()
     assert d['kind'] in ('Saída','Retorno') and d['model'] in CHECK_MODELS
     items={k:d['item'+str(i)] for i,k in enumerate(CHECK_MODELS[d['model']])}; assert all(x in ('Conforme','Não conforme','Não aplicável') for x in items.values())
     km=int(d['km']); note=d.get('note',''); assert 0<=km<=9999999 and len(note)<=2000 and ('Não conforme' not in items.values() or note)
     raw=d.get('photo',''); photo=base64.b64decode(raw,validate=True) if raw else None; assert not photo or (len(photo)<=1050000 and photo.startswith(b'\xff\xd8\xff') and photo.endswith(b'\xff\xd9'))
     c.execute('INSERT INTO inspections(client,vehicle,driver,kind,model,km,items,note,photo,recorded,actor) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(v['client'],v['id'],dr['id'],d['kind'],d['model'],km,json.dumps(items,ensure_ascii=False),note,photo,now().isoformat(),u['name']))
     old=c.execute('SELECT km FROM maint_odometer WHERE vehicle=?',(v['id'],)).fetchone()
     if not old or km>=old['km']:c.execute('INSERT INTO maint_odometer(vehicle,km,recorded,actor) VALUES(?,?,?,?) ON CONFLICT(vehicle) DO UPDATE SET km=excluded.km,recorded=excluded.recorded,actor=excluded.actor',(v['id'],km,now().isoformat(),u['name']))
     c.commit(); return self.redirect('/inspections')
    if p=='/inspection_resolve':
     assert not da and u['client'] is None; c.execute('UPDATE inspections SET resolved=? WHERE id=? AND resolved IS NULL',(localtime(now().isoformat())+' — '+u['name'],int(d['id']))); c.commit(); return self.redirect('/inspections')
    if da:
     assert da['active'] and p in ('/driver_action','/driver_evidence')
     if p=='/driver_evidence':
      c.execute('BEGIN IMMEDIATE'); o=c.execute("SELECT * FROM work_orders WHERE id=? AND driver_id=? AND client=? AND status IN ('Aberta','Em execução')",(int(d['id']),da['id'],da['client'])).fetchone(); assert o
      note=d.get('note',''); raw=d.get('photo',''); assert len(note)<=2000 and (note or raw)
      photo=base64.b64decode(raw,validate=True) if raw else None
      assert not photo or (len(photo)<=1050000 and photo.startswith(b'\xff\xd8\xff') and photo.endswith(b'\xff\xd9'))
      assert c.execute('SELECT COUNT(*) FROM os_evidence WHERE order_id=?',(o['id'],)).fetchone()[0]<20
      c.execute('INSERT INTO os_evidence(order_id,actor,note,photo,recorded) VALUES(?,?,?,?,?)',(o['id'],u['name'],note,photo,now().isoformat())); c.commit(); return self.redirect('/my_orders')
     c.execute('BEGIN IMMEDIATE'); o=c.execute('SELECT * FROM work_orders WHERE id=? AND driver_id=? AND client=?',(int(d['id']),da['id'],da['client'])).fetchone(); assert o
     action=d['action']; actions={r[0] for r in c.execute('SELECT action FROM driver_order_events WHERE order_id=?',(o['id'],))}; assert action not in actions
     if action=='Recebida': assert o['status']=='Aberta'
     elif action=='Iniciada':
      assert o['status']=='Aberta' and 'Recebida' in actions
      assert c.execute('SELECT 1 FROM driver_permissions WHERE driver=? AND vehicle=? AND ended IS NULL',(da['id'],o['vehicle'])).fetchone()
      assert not c.execute("SELECT 1 FROM work_orders WHERE id<>? AND status='Em execução' AND (driver_id=? OR vehicle=?)",(o['id'],da['id'],o['vehicle'])).fetchone()
      c.execute("UPDATE work_orders SET status='Em execução' WHERE id=?",(o['id'],))
     elif action=='Finalizada':
      assert o['status']=='Em execução' and 'Iniciada' in actions
      assert not c.execute('SELECT 1 FROM usage_sessions WHERE order_id=? AND ended IS NULL',(o['id'],)).fetchone()
      c.execute("UPDATE work_orders SET status='Concluída' WHERE id=?",(o['id'],))
     else: raise ValueError()
     c.execute('INSERT INTO driver_order_events(order_id,driver_id,action,recorded) VALUES(?,?,?,?)',(o['id'],da['id'],action,now().isoformat(timespec='seconds'))); c.commit(); return self.redirect('/my_orders')
    if p=='/fuel_add':
     from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
     assert u['client'] is None
     c.execute('BEGIN IMMEDIATE'); v=c.execute('SELECT * FROM vehicles WHERE id=?',(int(d['vehicle']),)).fetchone(); assert v
     dr=c.execute('SELECT * FROM drivers WHERE id=? AND client=? AND active=1',(int(d['driver']),v['client'])).fetchone(); assert dr
     day=datetime.date.fromisoformat(d['day']); km=int(d['km']); assert day<=maint_today() and 0<=km<=10000000 and d['kind'] in FUEL_TYPES
     last=c.execute('SELECT * FROM fuel WHERE vehicle=? ORDER BY day DESC,id DESC LIMIT 1',(v['id'],)).fetchone(); assert not last or (str(day)>=last['day'] and km>=last['km'])
     try:
      a,b=[Decimal(d[k])*1000 for k in ('liters','unit')]; assert all(x.is_finite() and 0<x<=10000000 and x==x.to_integral_value() for x in (a,b)); cents=int((a*b/10000).quantize(Decimal('1'),rounding=ROUND_HALF_UP)); assert cents>0
     except InvalidOperation:raise ValueError()
     c.execute('INSERT INTO fuel(vehicle,driver,driver_name,day,km,kind,ml,unit_mills,cents,full,actor,recorded) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(v['id'],dr['id'],dr['name'],str(day),km,d['kind'],int(a),int(b),cents,int(d.get('full')=='1'),u['name'],now().isoformat())); c.commit(); return self.redirect('/fuel')
    if p in ('/maint_plan','/maint_done','/maint_archive'):
     assert u['client'] is None
     c.execute('BEGIN IMMEDIATE'); today=maint_today()
     if p=='/maint_plan':
      vid=int(d['vehicle']); assert c.execute('SELECT 1 FROM vehicles WHERE id=?',(vid,)).fetchone()
     else:
      pl=c.execute('SELECT * FROM maint_plans WHERE id=? AND active=1',(int(d['id']),)).fetchone(); assert pl; vid=pl['vehicle']
     od=c.execute('SELECT * FROM maint_odometer WHERE vehicle=?',(vid,)).fetchone()
     if p=='/maint_plan':
      ik,idays,bk=map(int,(d['ik'],d['idays'],d['base_km'])); bd=datetime.date.fromisoformat(d['base_date']); assert 0<=ik<=1000000 and 0<=idays<=3650 and (ik or idays) and 0<=bk<=10000000 and bd<=today and 0<len(d['service'])<=150 and (not od or bk<=od['km'])
      c.execute('INSERT INTO maint_plans(vehicle,service,interval_km,interval_days,base_km,base_date) VALUES(?,?,?,?,?,?)',(vid,d['service'],ik,idays,bk,str(bd)))
     elif p=='/maint_archive': c.execute('UPDATE maint_plans SET active=0 WHERE id=?',(pl['id'],))
     else:
      from decimal import Decimal, InvalidOperation
      try:
       amounts=[Decimal(d[k])*100 for k in ('parts','labor')]; assert all(x.is_finite() and 0<=x<=10000000000 and x==x.to_integral_value() for x in amounts); parts,labor=map(int,amounts)
      except InvalidOperation: raise ValueError()
      km=int(d['km']); dt=datetime.date.fromisoformat(d['date']); assert pl['base_km']<=km<=10000000 and datetime.date.fromisoformat(pl['base_date'])<=dt<=today and 0<len(d['supplier'])<=150 and len(d.get('note',''))<=500
      c.execute('INSERT INTO maint_history(plan,done_date,km,supplier,parts,labor,note,actor,recorded) VALUES(?,?,?,?,?,?,?,?,?)',(pl['id'],str(dt),km,d['supplier'],parts,labor,d.get('note',''),u['name'],now().isoformat()))
      c.execute('UPDATE maint_plans SET base_km=?,base_date=? WHERE id=?',(km,str(dt),pl['id']))
      if not od or km>od['km']: c.execute('INSERT INTO maint_odometer VALUES(?,?,?,?) ON CONFLICT(vehicle) DO UPDATE SET km=excluded.km,recorded=excluded.recorded,actor=excluded.actor',(vid,km,now().isoformat(),u['name']))
     c.commit(); return self.redirect('/maintenance')
    if p=='/driver_accounts':
     assert u['client'] is None and len(d['password'])>=10
     driver=c.execute('SELECT * FROM drivers WHERE id=? AND active=1',(int(d['driver']),)).fetchone(); assert driver
     salt=secrets.token_hex(16); uid=c.execute('INSERT INTO users(name,salt,hash,client) VALUES(?,?,?,?)',(d['name'],salt,pw(d['password'],salt),driver['client'])).lastrowid
     c.execute('INSERT INTO driver_accounts(user_id,driver_id) VALUES(?,?)',(uid,driver['id'])); c.commit(); return self.redirect('/driver_accounts')
    if p=='/orders':
     c.execute('BEGIN IMMEDIATE'); v=c.execute('SELECT * FROM vehicles WHERE id=?',(int(d['vehicle']),)).fetchone(); assert v and (u['client'] is None or v['client']==u['client']); assert all(0<len(d[k].strip())<=500 for k in ('service','address'))
     msg=create_order(c,v,d);
     if msg=='OS criada com sucesso.': audit(c,c.execute('SELECT last_insert_rowid()').fetchone()[0],u['name'],'Criação da OS')
     c.commit(); return self.redirect('/orders?'+urllib.parse.urlencode({'msg':msg}))
    if p=='/order_status':
     c.execute('BEGIN IMMEDIATE'); assert not c.execute('SELECT 1 FROM usage_sessions WHERE order_id=? AND ended IS NULL',(int(d['id']),)).fetchone(); o=c.execute('SELECT * FROM work_orders WHERE id=?',(int(d['id']),)).fetchone(); assert o and (u['client'] is None or o['client']==u['client']); assert d['status'] in {'Aberta':('Em execução','Concluída','Cancelada'),'Em execução':('Concluída','Cancelada')}.get(o['status'],()); c.execute('UPDATE work_orders SET status=? WHERE id=?',(d['status'],o['id'])); audit(c,o['id'],u['name'],o['status']+' → '+d['status']); c.commit(); return self.redirect('/orders?number='+str(o['id'])+'&focus='+str(o['id'])+'#os-'+str(o['id']))
    if p=='/fence_link':
     c.execute('BEGIN IMMEDIATE'); o=c.execute("SELECT * FROM work_orders WHERE id=? AND status='Aberta'",(int(d['order']),)).fetchone(); assert o and (u['client'] is None or u['client']==o['client']); assert c.execute('SELECT 1 FROM fences WHERE id=? AND client=? AND archived IS NULL',(int(d['fence']),o['client'])).fetchone(); c.execute('INSERT INTO os_fences VALUES(?,?,?)',(o['id'],int(d['fence']),now().isoformat())); audit(c,o['id'],u['name'],'Cerca vinculada'); c.commit(); return self.redirect('/orders')
    assert u['client'] is None
    if p in ('/fence_archive','/fence_revision'):
     c.execute('BEGIN IMMEDIATE'); f=c.execute('SELECT * FROM fences WHERE id=? AND archived IS NULL',(int(d['id']),)).fetchone(); assert f
     assert not c.execute("SELECT 1 FROM os_fences l JOIN work_orders o ON o.id=l.order_id WHERE l.fence=? AND o.status IN ('Aberta','Em execução')",(f['id'],)).fetchone(), 'Cerca vinculada a OS aberta ou em execução'
     stamp=now().isoformat(); c.execute('UPDATE fences SET archived=? WHERE id=?',(stamp,f['id']))
     if p=='/fence_revision':
      lat,lon,r=map(float,(d['lat'],d['lon'],d['radius'])); assert -85<=lat<=85 and -180<=lon<=180 and 10<=r<=10000 and 0<len(d['name'].strip())<=150
      c.execute('INSERT INTO fences(client,name,lat,lon,radius,created) VALUES(?,?,?,?,?,?)',(f['client'],d['name'].strip(),lat,lon,r,stamp))
     c.commit(); return self.redirect('/fences')
    if p=='/fences':
     lat,lon,r=map(float,(d['lat'],d['lon'],d['radius'])); assert -85<=lat<=85 and -180<=lon<=180 and 10<=r<=10000 and 0<len(d['name'])<=150; c.execute('INSERT INTO fences(client,name,lat,lon,radius,created) VALUES(?,?,?,?,?,?)',(int(d['client']),d['name'],lat,lon,r,now().isoformat())); c.commit(); return self.redirect('/fences')
    if p=='/fence_test':
     f=c.execute('SELECT * FROM fences WHERE id=? AND archived IS NULL',(int(d['fence']),)).fetchone(); assert f; t=c.execute('SELECT t.* FROM trackers t JOIN vehicles v ON v.id=t.vehicle AND v.client=t.client WHERE t.vehicle=? AND t.client=?',(int(d['vehicle']),f['client'])).fetchone(); assert t and d['state'] in ('inside','outside'); lat=f['lat']+(2*f['radius']/111195 if d['state']=='outside' else 0); c.execute('INSERT INTO positions(tracker,vehicle,client,lat,lon,speed,recorded,source) VALUES(?,?,?,?,?,?,?,?)',(t['id'],t['vehicle'],t['client'],lat,f['lon'],0,now().isoformat(timespec='microseconds'),'SIMULADO')); c.commit(); return self.redirect('/fences')
    if p in ('/usage_start','/usage_end'):
     c.execute('BEGIN IMMEDIATE')
     if p=='/usage_start':
      v=c.execute('SELECT * FROM vehicles WHERE id=?',(int(d['vehicle']),)).fetchone(); assert v
      code=d['code'].upper(); assert 0<len(code)<=64 and all(ch in '0123456789ABCDEF' for ch in code)
      msg=usage_start(c,v,code,u['name'],int(d['order_id']) if d.get('order_id') else None)
     else:
      cur=c.execute('UPDATE usage_sessions SET ended=?,closed_by=? WHERE id=? AND ended IS NULL AND NOT EXISTS (SELECT 1 FROM reservation_trips WHERE usage=usage_sessions.id)',(now().isoformat(timespec='seconds'),u['name'],int(d['id']))); msg='Utilização encerrada' if cur.rowcount else 'Utilização já encerrada ou inexistente'
     c.commit(); return self.redirect('/usage?'+urllib.parse.urlencode({'msg':msg}))
    if p=='/identify':
     c.execute('BEGIN IMMEDIATE'); v=c.execute('SELECT * FROM vehicles WHERE id=?',(int(d['vehicle']),)).fetchone(); assert v
     code=d['code'].upper(); assert 0<len(code)<=64 and all(ch in '0123456789ABCDEF' for ch in code)
     identify(c,v,code,u['name']); c.commit(); return self.redirect('/identification')
    if p=='/permissions':
     c.execute('BEGIN IMMEDIATE')
     dr=c.execute('SELECT * FROM drivers WHERE id=? AND active=1',(int(d['driver']),)).fetchone(); assert dr, 'Motorista inativo ou inexistente.'
     allowed={r['id'] for r in c.execute('SELECT id FROM vehicles WHERE client=?',(dr['client'],))}
     wanted={int(k[2:]) for k in d if k.startswith('v_')}; assert wanted<=allowed, 'Veículo de outro cliente.'
     current={r['vehicle'] for r in c.execute('SELECT vehicle FROM driver_permissions WHERE driver=? AND ended IS NULL',(dr['id'],))}; stamp=now().isoformat()
     for v in wanted-current: c.execute('INSERT INTO driver_permissions(driver,vehicle,started,granted_by) VALUES(?,?,?,?)',(dr['id'],v,stamp,u['name']))
     for v in current-wanted: c.execute('UPDATE driver_permissions SET ended=?,revoked_by=? WHERE driver=? AND vehicle=? AND ended IS NULL',(stamp,u['name'],dr['id'],v))
     c.commit(); return self.redirect('/permissions')
    if p in ('/vehicle_profile','/vehicle_doc_add'):
     assert u['client'] is None
     ident=int(d['vehicle']); assert c.execute('SELECT 1 FROM vehicles WHERE id=?',(ident,)).fetchone()
     c.execute('BEGIN IMMEDIATE'); stamp=now().isoformat()
     if p=='/vehicle_profile':
      data={k:d.get(k,'') for k in VEHICLE_FIELDS}; assert all(len(v)<=200 for v in data.values())
      c.execute('INSERT INTO vehicle_profiles VALUES(?,?) ON CONFLICT(vehicle) DO UPDATE SET data=excluded.data',(ident,json.dumps(data,ensure_ascii=False))); c.execute('INSERT INTO vehicle_profile_audit(vehicle,actor,recorded) VALUES(?,?,?)',(ident,u['name'],stamp))
     else:
      kind=d['kind']; number=d.get('number',''); category=d.get('category','').upper(); issued=d['issued']; due=d.get('due',''); issuer=d.get('issuer',''); assert kind in VEHICLE_DOC_TYPES and len(number)<=100 and len(category)<=30 and len(issuer)<=150
      datetime.date.fromisoformat(issued)
      if due: assert datetime.date.fromisoformat(due)>=datetime.date.fromisoformat(issued)
      if kind in ('Licenciamento','IPVA','Seguro veicular','Tacógrafo'): assert due
      if kind in ('IPVA','Outro','Autorização especial'): assert category, 'Informe a referência ou parcela.'
      c.execute('UPDATE vehicle_docs SET superseded=1 WHERE vehicle=? AND kind=? AND superseded=0'+(' AND category=?' if kind in ('IPVA','Outro','Autorização especial') else ''),(ident,kind,category) if kind in ('IPVA','Outro','Autorização especial') else (ident,kind))
      c.execute('INSERT INTO vehicle_docs(vehicle,kind,number,category,issued,due,issuer,actor,recorded) VALUES(?,?,?,?,?,?,?,?,?)',(ident,kind,number,category,issued,due,issuer,u['name'],stamp))
     c.commit(); return self.redirect('/vehicle_docs?vehicle='+str(ident))
    if p in ('/driver_profile','/driver_doc_add'):
     assert u['client'] is None
     ident=int(d['driver']); assert c.execute('SELECT 1 FROM drivers WHERE id=?',(ident,)).fetchone()
     c.execute('BEGIN IMMEDIATE'); stamp=now().isoformat()
     if p=='/driver_profile':
      data={k:d.get(k,'') for k in PROFILE_FIELDS}; assert all(len(v)<=200 for v in data.values())
      for k in ('birth','admission'):
       if data[k]:datetime.date.fromisoformat(data[k])
      c.execute('INSERT INTO driver_profiles VALUES(?,?) ON CONFLICT(driver) DO UPDATE SET data=excluded.data',(ident,json.dumps(data,ensure_ascii=False))); c.execute('INSERT INTO driver_profile_audit(driver,actor,recorded) VALUES(?,?,?)',(ident,u['name'],stamp))
     else:
      kind=d['kind']; number=d.get('number',''); category=d.get('category','').upper(); issued=d['issued']; due=d.get('due',''); issuer=d.get('issuer',''); assert kind in DOC_TYPES and len(number)<=100 and len(category)<=30 and len(issuer)<=150
      datetime.date.fromisoformat(issued)
      if due: assert datetime.date.fromisoformat(due)>=datetime.date.fromisoformat(issued)
      if kind=='CNH': assert number and category in ('A','B','C','D','E','AB','AC','AD','AE','ACC') and due
      c.execute('UPDATE driver_docs SET superseded=1 WHERE driver=? AND kind=? AND superseded=0'+('' if kind=='CNH' else ' AND category=?'),(ident,kind) if kind=='CNH' else (ident,kind,category))
      c.execute('INSERT INTO driver_docs(driver,kind,number,category,issued,due,issuer,actor,recorded) VALUES(?,?,?,?,?,?,?,?,?)',(ident,kind,number,category,issued,due,issuer,u['name'],stamp))
     c.commit(); return self.redirect('/driver_docs?driver='+str(ident))
    if p in ('/drivers','/driver_edit','/ibuttons','/ibutton_assign','/ibutton_status'):
     c.execute('BEGIN IMMEDIATE')
     if p in ('/drivers','/driver_edit'):
      assert 0<len(d['name'])<=150 and 0<len(d['registration'])<=50
      if p=='/drivers': c.execute('INSERT INTO drivers(client,name,registration) VALUES(?,?,?)',(int(d['client']),d['name'],d['registration']))
      else:
       assert d['active'] in ('0','1'); ident=int(d['id']); assert c.execute('SELECT 1 FROM drivers WHERE id=?',(ident,)).fetchone()
       if d['active']=='0': assert not c.execute('SELECT 1 FROM ibutton_assignments WHERE driver=? AND ended IS NULL',(ident,)).fetchone(), 'Devolva o iButton primeiro'
       if d['active']=='0': c.execute('UPDATE driver_permissions SET ended=?,revoked_by=? WHERE driver=? AND ended IS NULL',(now().isoformat(),u['name'],ident))
       c.execute('UPDATE drivers SET name=?,registration=?,active=? WHERE id=?',(d['name'],d['registration'],int(d['active']),ident))
     elif p=='/ibuttons':
      code=d['code'].upper(); assert 0<len(code)<=64 and all(ch in '0123456789ABCDEF' for ch in code)
      c.execute('INSERT INTO ibuttons(client,code) VALUES(?,?)',(int(d['client']),code))
     else:
      r=c.execute('SELECT * FROM ibuttons WHERE id=?',(int(d['id']),)).fetchone(); assert r
      if p=='/ibutton_assign':
       driver=c.execute('SELECT * FROM drivers WHERE id=? AND client=? AND active=1',(int(d['driver']),r['client'])).fetchone(); assert driver, 'Motorista inativo ou de outro cliente.'; assert r['status']=='Disponível', 'iButton indisponível.'; assert not c.execute('SELECT 1 FROM ibutton_assignments WHERE driver=? AND ended IS NULL',(driver['id'],)).fetchone(), 'Este motorista já possui um iButton associado.'
       c.execute('INSERT INTO ibutton_assignments(ibutton,driver,started) VALUES(?,?,?)',(r['id'],driver['id'],now().isoformat())); c.execute("UPDATE ibuttons SET status='Em utilização' WHERE id=?",(r['id'],))
      else:
       assert d['status'] in ('Disponível','Extraviado','Danificado'); c.execute('UPDATE ibutton_assignments SET ended=? WHERE ibutton=? AND ended IS NULL',(now().isoformat(),r['id'])); c.execute('UPDATE ibuttons SET status=? WHERE id=?',(d['status'],r['id']))
     c.commit(); return self.redirect('/drivers' if p in ('/drivers','/driver_edit') else '/ibuttons')
    if p=='/rx_test':
     try:
      _rx_connect='127.0.0.1' if RX_HOST in ('0.0.0.0','') else RX_HOST
      with socket.create_connection((_rx_connect,RX_PORT),timeout=3) as sock:
       sock.sendall((json.dumps({'imei':d['imei'],'lat':-22.3145,'lon':-49.0587,'speed':25})+'\n').encode()); sock.recv(1024)
     except OSError: return self.send('Receptor indisponível',503)
     return self.redirect('/diagnostics')
    if p=='/rules':
     speed=float(d['speed']); offline=int(d['offline']); assert 1<=speed<=250 and 1<=offline<=10080; c.execute('INSERT INTO alert_rules(client,speed,offline) VALUES(?,?,?) ON CONFLICT(client) DO UPDATE SET speed=excluded.speed,offline=excluded.offline',(int(d['client']),speed,offline)); c.commit(); return self.redirect('/alerts?client='+str(int(d['client'])))
    if p=='/simulate':
     for t in c.execute('SELECT t.id,t.vehicle,t.client FROM trackers t JOIN vehicles v ON v.id=t.vehicle AND v.client=t.client').fetchall():
      prev=c.execute('SELECT lat,lon FROM positions WHERE tracker=? ORDER BY id DESC LIMIT 1',(t['id'],)).fetchone()
      lat,lon=(prev['lat'],prev['lon']) if prev else (-22.3145+random.uniform(-.025,.025),-49.0587+random.uniform(-.025,.025))
      c.execute('INSERT INTO positions(tracker,vehicle,client,lat,lon,speed,recorded,source) VALUES(?,?,?,?,?,?,?,?)',(t['id'],t['vehicle'],t['client'],lat+random.uniform(-.002,.002),lon+random.uniform(-.002,.002),random.randint(0,60),datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),'SIMULADO'))
     return self.redirect('/monitor')
    if p=='/clients':c.execute('INSERT INTO clients(name) VALUES(?)',(d['name'],))
    elif p=='/vehicles':c.execute('INSERT INTO vehicles(client,plate,model) VALUES(?,?,?)',(int(d['client']),d['plate'].upper(),d['model']))
    elif p=='/trackers':
     assert len(d['imei'])==15 and d['imei'].isdigit(); v=d.get('vehicle'); assert not v or c.execute('SELECT 1 FROM vehicles WHERE id=? AND client=?',(v,d['client'])).fetchone(); c.execute('INSERT INTO trackers(client,imei,chip,vehicle) VALUES(?,?,?,?)',(d['client'],d['imei'],d.get('chip',''),v or None))
    elif p=='/users':
     assert len(d['password'])>=10; salt=secrets.token_hex(16);c.execute('INSERT INTO users(name,salt,hash,client) VALUES(?,?,?,?)',(d['name'],salt,pw(d['password'],salt),d['client'])); user_audit(c,u['name'],d['name'],'Conta criada')
    else:raise ValueError()
   self.redirect(p)
  except AssertionError as exc:
   if str(exc): return self.send('<article>'+e(str(exc))+' <a href="'+('/vehicle_requests' if self.path.startswith(('/request_','/trip_')) else '/reservations' if self.path.startswith('/reservation_') else '/permissions' if self.path=='/permissions' else '/drivers' if self.path=='/driver_edit' else '/ibuttons')+'">Voltar</a></article>',400)
   self.send('<article>Dados inválidos ou acesso negado. <a href="/">Voltar</a></article>',400)
  except (ValueError,KeyError,*db_mod.DB_ERRORS,binascii.Error):self.send('<article>Dados invalidos, duplicados ou acesso negado. <a href="/">Voltar</a></article>',400)
 def redirect(self,p,cookie=None):
  self.send_response(303);self.send_header('Location',p);
  if cookie:self.send_header('Set-Cookie',cookie)
  self.end_headers()
if __name__=='__main__':
 try:
  rx=RXServer((RX_HOST,RX_PORT),Receiver); threading.Thread(target=rx.serve_forever,daemon=True).start(); rx_state='Ativo'
 except OSError as exc: rx_state='Falha: '+str(exc)
 _db_label='PostgreSQL (DATABASE_URL)' if db_mod.is_postgres() else str(db)
 print('BAURUTRAC 0.20.0 - Banco:',_db_label); server=http.server.ThreadingHTTPServer((BIND_HOST,PORT),H); print('Acesso: http://'+BIND_HOST+':'+str(PORT),flush=True)
 def _shutdown(signum,frame):
  threading.Thread(target=server.shutdown,daemon=True).start()
 signal.signal(signal.SIGTERM,_shutdown)
 signal.signal(signal.SIGINT,_shutdown)
 if os.environ.get('BAURUTRAC_NO_BROWSER')!='1': threading.Timer(1,lambda:webbrowser.open('http://'+BIND_HOST+':'+str(PORT))).start()
 try:
  server.serve_forever()
 finally:
  server.server_close()
  db_mod.close_pool()
