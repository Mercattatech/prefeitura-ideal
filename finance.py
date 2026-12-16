import datetime, html, json, io, zipfile, urllib.parse
from decimal import Decimal
from xml.sax.saxutils import escape
E=lambda x:html.escape(str(x),quote=True)
def migrate(c):
 c.executescript('''CREATE TABLE IF NOT EXISTS finance_expenses(id INTEGER PRIMARY KEY,vehicle INTEGER NOT NULL REFERENCES vehicles(id),day TEXT NOT NULL,description TEXT NOT NULL,cents INTEGER NOT NULL CHECK(cents>0),reference TEXT NOT NULL,actor TEXT NOT NULL,recorded TEXT NOT NULL,UNIQUE(vehicle,reference)); CREATE TABLE IF NOT EXISTS finance_hours(id INTEGER PRIMARY KEY,vehicle INTEGER NOT NULL REFERENCES vehicles(id),day TEXT NOT NULL,hours_milli INTEGER NOT NULL CHECK(hours_milli>=0),actor TEXT NOT NULL,recorded TEXT NOT NULL,UNIQUE(vehicle,day));''')
def money(n):return 'R$ '+f'{n/100:,.2f}'.translate(str.maketrans(',.','.,'))
def data(c,client,params):
 today=datetime.date.today(); lo=params.get('from',[str(today.replace(day=1))])[0]; hi=params.get('to',[str(today)])[0]; lo=str(datetime.date.fromisoformat(lo)); hi=str(datetime.date.fromisoformat(hi)); assert lo<=hi
 vf=params.get('vehicle',[''])[0]; cf=params.get('client',[''])[0]; dept=params.get('department',[''])[0]
 vehicles=[dict(r) for r in c.execute('SELECT v.*,cl.name AS customer,p.data FROM vehicles v JOIN clients cl ON cl.id=v.client LEFT JOIN vehicle_profiles p ON p.vehicle=v.id WHERE (? IS NULL OR v.client=?) ORDER BY cl.name,v.plate',(client,client))]
 for v in vehicles:v['department']=json.loads(v['data'] or '{}').get('department') or 'Não informado'
 selected=[v for v in vehicles if (not vf or str(v['id'])==vf) and (not cf or str(v['client'])==cf) and (not dept or v['department']==dept)]
 entries=[]; summary=[]
 for v in selected:
  vid=v['id']; rows=[]
  for category,sql in [('Combustível','SELECT id,day,kind AS description,cents,ml FROM fuel WHERE vehicle=? AND day BETWEEN ? AND ?'),('Preventiva','SELECT h.id,h.done_date AS day,p.service AS description,h.parts+h.labor AS cents,0 AS ml FROM maint_history h JOIN maint_plans p ON p.id=h.plan WHERE p.vehicle=? AND h.done_date BETWEEN ? AND ?'),('Corretiva',"SELECT id,done_date AS day,defect AS description,parts+labor AS cents,0 AS ml FROM repairs WHERE vehicle=? AND status='Concluída' AND done_date BETWEEN ? AND ?"),('Operacional','SELECT id,day,description,cents,0 AS ml FROM finance_expenses WHERE vehicle=? AND day BETWEEN ? AND ?')]:
   for r in c.execute(sql,(vid,lo,hi)):rows.append([v['customer'],v['department'],v['plate'],r['day'],category,r['id'],r['description'],r['cents']/100,r['ml']/1000])
  entries.extend(rows); total=round(sum(r[7] for r in rows)*100); liters=sum(r[8] for r in rows)
  # Boundary readings only: never use simulated GPS or extrapolate.
  km=c.execute('SELECT km,recorded FROM maint_odo_audit WHERE vehicle=? AND substr(recorded,1,10) BETWEEN ? AND ? ORDER BY recorded,id',(vid,lo,hi)).fetchall()
  hrs=c.execute('SELECT hours_milli,day FROM finance_hours WHERE vehicle=? AND day BETWEEN ? AND ? ORDER BY day',(vid,lo,hi)).fetchall()
  # Require readings on both boundary dates, distinct dates and positive delta.
  dist=km[-1][0]-km[0][0] if len(km)>1 and lo!=hi and km[0][1][:10]==lo and km[-1][1][:10]==hi else None
  hours=(hrs[-1][0]-hrs[0][0])/1000 if len(hrs)>1 and lo!=hi and hrs[0][1]==lo and hrs[-1][1]==hi else None
  summary.append([v['customer'],v['department'],v['plate'],total/100,liters,dist,hours,round(total/100/dist,4) if dist and dist>0 else None,round(total/100/hours,4) if hours and hours>0 else None])
 return lo,hi,vehicles,entries,summary
HEAD=['Cliente','Secretaria atual','Placa','Data','Origem','ID origem','Descrição','Valor R$','Litros']; SUM=['Cliente','Secretaria atual','Placa','Total R$','Litros','Km medidos','Horas medidas','R$/km','R$/hora']
def table(headers,rows):return '<table><tr>'+''.join('<th>'+E(h)+'</th>' for h in headers)+'</tr>'+''.join('<tr>'+''.join('<td>'+E('—' if x is None else x)+'</td>' for x in r)+'</tr>' for r in rows)+'</table>'
def render(c,client,params,admin):
 lo,hi,vs,rows,summary=data(c,client,params); opts=lambda values,key: ''.join('<option value="'+E(k)+'"'+(' selected' if str(k)==params.get(key,[''])[0] else '')+'>'+E(v)+'</option>' for k,v in values)
 vo=opts([(v['id'],v['customer']+' / '+v['plate']) for v in vs],'vehicle'); co=opts(sorted(set((v['client'],v['customer']) for v in vs)),'client'); de=opts([(d,d) for d in sorted(set(v['department'] for v in vs))],'department'); query=urllib.parse.urlencode({k:v[0] for k,v in params.items() if k in ('from','to','vehicle','client','department')}); total=round(sum(r[7] for r in rows)*100)
 out='<h3>BAURUTRAC | Gestão financeira</h3><p>Registros operacionais manuais, não inclui simuladores demonstrativos. Custos registrados, não fluxo de caixa. Secretaria atual do cadastro (não histórico).</p><form method="get"><label>De <input type="date" name="from" value="'+lo+'"></label><label>Até <input type="date" name="to" value="'+hi+'"></label><select name="client"><option value="">Todos clientes</option>'+co+'</select><select name="vehicle"><option value="">Todos veículos</option>'+vo+'</select><select name="department"><option value="">Todas secretarias</option>'+de+'</select><button>Filtrar</button></form><h3>Período '+lo+' a '+hi+' | '+money(total)+'</h3>'
 for cat in ('Combustível','Preventiva','Corretiva','Operacional'):
  n=round(sum(r[7] for r in rows if r[4]==cat)*100); out+='<p>'+cat+' — '+money(n)+' <meter min="0" max="'+str(max(1,total))+'" value="'+str(n)+'"></meter></p>'
 out+='<p><a href="/finance_xlsx?'+E(query)+'">Exportar Excel (.xlsx)</a> <button onclick="window.print()">Imprimir / Salvar PDF</button></p><h3>Custos por veículo</h3>'+table(SUM,summary)+'<p>Indicadores por km/hora somente com leituras nas duas datas-limite e avanço positivo. Consumo em km/l: consulte Abastecimento (método tanque cheio).</p><h3>Custos por secretaria</h3>'
 groups={}
 for r in summary:groups[(r[0],r[1])]=groups.get((r[0],r[1]),0)+r[3]
 out+=table(['Cliente','Secretaria atual','Total R$'],[[*k,round(v,2)] for k,v in groups.items()])+'<h3>Lançamentos por origem</h3>'+table(HEAD,sorted(rows,key=lambda r:(r[3],r[4],r[5])))
 if admin:
  out+='<h3>Nova despesa operacional (não repetir combustível ou manutenção)</h3><form method="post" action="/finance_expense"><select name="vehicle" required>'+vo+'</select><input type="date" name="day" required><input name="description" placeholder="Pedágio, estacionamento etc." required maxlength="150"><input name="reference" placeholder="Referência única do comprovante" required maxlength="100"><input type="number" name="amount" min="0.01" step="0.01" required><button>Registrar despesa</button></form><h3>Horímetro acumulado</h3><form method="post" action="/finance_hours"><select name="vehicle" required>'+vo+'</select><input type="date" name="day" required><input type="number" name="hours" min="0" step="0.001" required><button>Registrar leitura</button></form>'
 return out
def post(c,u,p,d):
 vid=int(d['vehicle']); assert c.execute('SELECT 1 FROM vehicles WHERE id=?',(vid,)).fetchone(),'Veículo inexistente'; day=str(datetime.date.fromisoformat(d['day'])); assert day<=str(datetime.date.today()),'Data futura'; stamp=datetime.datetime.now(datetime.timezone.utc).isoformat(); c.execute('BEGIN IMMEDIATE')
 if p=='/finance_expense':
  n=Decimal(d['amount'])*100; assert n.is_finite() and 0<n<=10000000000 and n==int(n),'Valor inválido'; assert 0<len(d['description'])<=150 and 0<len(d['reference'])<=100; assert not c.execute('SELECT 1 FROM finance_expenses WHERE vehicle=? AND reference=?',(vid,d['reference'])).fetchone(),'Comprovante já registrado para este veículo'; c.execute('INSERT INTO finance_expenses(vehicle,day,description,cents,reference,actor,recorded) VALUES(?,?,?,?,?,?,?)',(vid,day,d['description'],int(n),d['reference'],u['name'],stamp))
 else:
  n=Decimal(d['hours'])*1000; assert n.is_finite() and 0<=n<=10000000000 and n==int(n),'Horímetro inválido'; assert not c.execute('SELECT 1 FROM finance_hours WHERE vehicle=? AND ((day<=? AND hours_milli>?) OR (day>=? AND hours_milli<?) OR day=?)',(vid,day,int(n),day,int(n),day)).fetchone(),'Leitura regressiva ou data já registrada'; c.execute('INSERT INTO finance_hours(vehicle,day,hours_milli,actor,recorded) VALUES(?,?,?,?,?)',(vid,day,int(n),u['name'],stamp))
 c.commit()
def xlsx(c,client,params):
 lo,hi,vs,rows,summary=data(c,client,params); buf=io.BytesIO(); ns='http://schemas.openxmlformats.org/spreadsheetml/2006/main'; rel='http://schemas.openxmlformats.org/officeDocument/2006/relationships'; pkg='http://schemas.openxmlformats.org/package/2006/relationships'
 with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
  z.writestr('[Content_Types].xml','<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'+''.join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in (1,2))+'</Types>')
  z.writestr('_rels/.rels',f'<Relationships xmlns="{pkg}"><Relationship Id="rId1" Type="{rel}/officeDocument" Target="xl/workbook.xml"/></Relationships>'); z.writestr('xl/workbook.xml',f'<workbook xmlns="{ns}" xmlns:r="{rel}"><sheets><sheet name="Lancamentos" sheetId="1" r:id="rId1"/><sheet name="Veiculos" sheetId="2" r:id="rId2"/></sheets></workbook>'); z.writestr('xl/_rels/workbook.xml.rels',f'<Relationships xmlns="{pkg}">'+''.join(f'<Relationship Id="rId{i}" Type="{rel}/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in (1,2))+'</Relationships>')
  for i,rr in enumerate(([HEAD]+rows,[SUM]+summary),1):
   z.writestr(f'xl/worksheets/sheet{i}.xml',f'<worksheet xmlns="{ns}"><sheetData>'+''.join('<row>'+''.join('<c/>' if x is None else f'<c><v>{x}</v></c>' if isinstance(x,(int,float)) else '<c t="inlineStr"><is><t>'+escape(str(x))+'</t></is></c>' for x in r)+'</row>' for r in rr)+'</sheetData></worksheet>')
 return buf.getvalue()
