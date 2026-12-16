import socket
from capture_config import HOST, PORT
if HOST != "127.0.0.1": raise SystemExit("Teste artificial permitido apenas em loopback")
with socket.create_connection((HOST,PORT),timeout=5) as s:
 s.sendall(b'BAURUTRAC_TESTE_ARTIFICIAL\x00\x01\xff')
print('Amostra artificial enviada. Confira o diagnostico na plataforma.')
