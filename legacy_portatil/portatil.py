import os,sys,json,sqlite3,datetime,socket,ipaddress,subprocess,signal,time
from pathlib import Path
BASE=Path(__file__).resolve().parent
MODES=('demonstracao','teste_real','operacao_real')
FILES=('baurutrac.sqlite3','capture_0140.sqlite3','vehicle_lab_0148.sqlite3')
def settings():
 p=BASE/'config_local.json'
 return json.loads(p.read_text(encoding='utf8')) if p.exists() else {'modo':'demonstracao','ip':'127.0.0.1','porta_captura':8791}
def setup():
 s=settings(); mode=s['modo']; assert mode in MODES
 root=BASE/'dados'/mode/'BAURUTRAC';root.mkdir(parents=True,exist_ok=True)
 os.environ['LOCALAPPDATA']=str(root.parent);os.environ['BAURUTRAC_LAN_IP']=s['ip'];os.environ['BAURUTRAC_CAPTURE_PORT']=str(s['porta_captura']);os.environ['BAURUTRAC_RX_PORT']='8790';os.environ['BAURUTRAC_CAPTURE_HOST']='127.0.0.1';os.environ['BAURUTRAC_ACK_LAB']='0'
 return s,root
def copydb(src,dst):
 with sqlite3.connect(src.resolve().as_uri()+'?mode=ro',uri=True) as a:
  if a.execute('pragma integrity_check').fetchone()[0]!='ok':raise RuntimeError('Banco invalido: '+str(src))
  with sqlite3.connect(dst) as b:a.backup(b)
def backup(root):
 dest=BASE/'backups'/root.parent.name/datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f');dest.mkdir(parents=True)
 for name in FILES:
  if (root/name).exists():copydb(root/name,dest/name)
 print('Backup:',dest);return dest
def check(s,root):
 print('Python:',sys.version,'Modo:',s['modo'],'Banco:',root)
 assert sys.version_info >= (3,10),'Python 3.10 ou superior necessario'
 ip=ipaddress.IPv4Address(s['ip']);assert ip.is_loopback or any(ip in ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
 for host,port in [(str(ip),8788),('127.0.0.1',8790),('127.0.0.1',int(s['porta_captura']))]:
  with socket.socket() as sock:sock.bind((host,port))
  print('Porta livre:',host,port)
 for name in FILES:
  if (root/name).exists():
   with sqlite3.connect(root/name) as c:assert c.execute('pragma integrity_check').fetchone()[0]=='ok'
 print('IP configurado:',ip,'IPs candidatos:',socket.gethostbyname_ex(socket.gethostname())[2])
def main():
 s,root=setup(); cmd=sys.argv[1] if len(sys.argv)>1 else 'diagnostico'
 if cmd=='backup':backup(root);return
 if cmd in ('restaurar','importar'):
  check(s,root);src=Path(input('Pasta de origem dos bancos SQLite: ').strip().strip('"'));assert (src/FILES[0]).is_file()
  assert input('Confirme SUBSTITUIR no modo '+s['modo']+': ')=='SUBSTITUIR';backup(root)
  for name in FILES:
   if (src/name).is_file():
    tmp=root/(name+'.tmp');copydb(src/name,tmp);os.replace(tmp,root/name)
  return
 if cmd=='configurar':
  print('IPs candidatos:',socket.gethostbyname_ex(socket.gethostname())[2]);mode=input('Modo demonstracao ou teste_real: ').strip();assert mode in MODES[:2];ip=input('IPv4 privado (127.0.0.1 para local): ').strip();s.update(modo=mode,ip=ip);check(s,root);(BASE/'config_local.json').write_text(json.dumps(s,indent=2));return
 check(s,root)
 if cmd=='diagnostico':return
 if s['modo']=='operacao_real':raise RuntimeError('Operacao comercial bloqueada ate homologacao')
 if cmd=='instalar':
  backup(root);import server;print('Banco inicializado.');return
 if cmd=='iniciar':
  backup(root);print('Encerre com Ctrl+C nesta janela.');subprocess.run([sys.executable,str(BASE/'server.py')],cwd=BASE,check=True)
 if cmd=='capturar':
  assert s['modo']=='teste_real';subprocess.run([sys.executable,str(BASE/'capture.py')],cwd=BASE,check=True)
if __name__=='__main__':main()
