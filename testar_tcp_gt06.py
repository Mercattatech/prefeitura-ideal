import socket, struct
from simulador_gt06 import frame
from capture_config import HOST, PORT
assert HOST=='127.0.0.1', 'Teste somente local'
login=frame(1,bytes.fromhex('0000000000000018'),1)
gps=frame(0x12,bytes([26,12,13,21,0,0,0xc8])+struct.pack('>IIBH',40166100,88305660,25,0x1800)+bytes(8),2)
heartbeat=frame(0x13,bytes([0,4,3,0,1]),3)
bad=bytearray(login); bad[-3]^=1
with socket.create_connection((HOST,PORT),timeout=3) as s:
 s.sendall(login[:4]); s.sendall(login[4:]+gps+heartbeat+bad); s.shutdown(socket.SHUT_WR)
 assert s.recv(1024)==b'', 'Resposta inesperada'
print('4 quadros sinteticos enviados; nenhum ACK recebido. Confira Comunicacao de rastreadores.')
