"""Captura passiva; ACK apenas em laboratorio loopback explicitamente ativado."""
import socketserver, datetime, os, signal, threading, time
import db
from pathlib import Path
from capture_config import HOST, PORT
from simulador_gt06 import Stream, decode
DB=None if db.is_postgres() else (db.sqlite_root()/'capture_0140.sqlite3')
LAB=os.environ.get('BAURUTRAC_ACK_LAB')=='1'
if LAB and HOST!='127.0.0.1': raise ValueError('ACK de laboratorio somente loopback')
def record(peer,event,data=b''):
 with db.capture_conn(DB) as c:
  if not db.is_postgres():
   c.execute('CREATE TABLE IF NOT EXISTS capture(id INTEGER PRIMARY KEY, recorded TEXT, peer TEXT, event TEXT, hex TEXT, size INTEGER)')
  c.execute('INSERT INTO capture(recorded,peer,event,hex,size) VALUES(?,?,?,?,?)',(datetime.datetime.now(datetime.timezone.utc).isoformat(),peer,event,data.hex(' ').upper(),len(data)))
  c.execute('DELETE FROM capture WHERE id <= (SELECT max(id)-2000 FROM capture)')
 print(event,peer,len(data),data.hex(' ').upper()[:100],flush=True)
class Handler(socketserver.BaseRequestHandler):
 def handle(self):
  peer=str(self.client_address); self.request.settimeout(5); stream=Stream(); imei=None; start=time.monotonic()
  try:
   record(peer,'Conexao')
   for _ in range(32):
    if time.monotonic()-start>30: break
    data=self.request.recv(4096)
    if not data: break
    record(peer,'Fragmento TCP nao validado',data)
    for packet in stream.feed(data):
     result,ack=decode(packet); record(peer,'Quadro GT06 candidato',packet)
     if not LAB: continue
     if result.startswith('Login ficticio IMEI '):
      candidate=result.split()[-1]
      if candidate not in ('000000000000018','000000000000026') or (imei and imei!=candidate):
       record(peer,'LAB login recusado',packet); continue
      imei=candidate; record(peer,'LAB sessao IMEI '+imei)
     elif result.startswith(('Heartbeat ficticio','GPS ficticio')):
      if not imei: record(peer,'LAB sem login',packet); continue
     else: record(peer,'LAB quadro rejeitado',packet); continue
     if ack:
      self.request.sendall(ack); record(peer,'LAB ACK enviado',ack)
     else: record(peer,'LAB GPS sem ACK',packet)
   if stream.buf: record(peer,'Fluxo incompleto ao encerrar')
  except (OSError,ValueError): record(peer,'Sessao interrompida')
  finally: record(peer,'Desconexao')
class Server(socketserver.ThreadingTCPServer):
 allow_reuse_address=True; daemon_threads=True
 slots=threading.BoundedSemaphore(8)
 def process_request(self,request,address):
  if not self.slots.acquire(False): self.shutdown_request(request); return
  try: super().process_request(request,address)
  except BaseException: self.slots.release(); raise
 def process_request_thread(self,request,address):
  try: super().process_request_thread(request,address)
  finally: self.slots.release()
if __name__=='__main__':
 if db.is_postgres():
  db.init_postgres_schema()
 with Server((HOST,PORT),Handler) as server:
  def _shutdown(signum,frame):
   threading.Thread(target=server.shutdown,daemon=True).start()
  signal.signal(signal.SIGTERM,_shutdown)
  signal.signal(signal.SIGINT,_shutdown)
  print(f'BAURUTRAC 0.14.8 - {HOST}:{PORT}; '+('ACK LAB SIMULADO' if LAB else 'captura passiva sem ACK')+'; Ctrl+C para encerrar',flush=True)
  try:
   server.serve_forever()
  finally:
   db.close_pool()
