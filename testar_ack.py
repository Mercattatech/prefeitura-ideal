import socket, concurrent.futures, time
from simulador_gt06 import frame, Stream
from capture_config import HOST,PORT
assert HOST=='127.0.0.1'
def test(code):
 login=frame(1,bytes.fromhex('0'+code),1); hb=frame(0x13,bytes([0,4,3,0,1]),3); bad=bytearray(hb); bad[-3]^=1
 with socket.create_connection((HOST,PORT),timeout=5) as s:
  s.sendall(hb+login[:4]); time.sleep(.05); s.sendall(login[4:]+hb+bad); s.shutdown(socket.SHUT_WR)
  stream=Stream(); received=[]
  while True:
   data=s.recv(4096)
   if not data: break
   received.extend(stream.feed(data))
  assert received==[frame(1,b'',1),frame(0x13,b'',3)],received
  print('OK IMEI ficticio',code,'2 ACK conferidos; heartbeat sem login e CRC invalido sem ACK')
with concurrent.futures.ThreadPoolExecutor(2) as ex:
 list(ex.map(test,['000000000000018','000000000000026']))
print('OK: duas sessoes TCP; 4 ACK conferidos. Nenhum equipamento real.')
