import os, ipaddress
HOST = str(ipaddress.IPv4Address(os.environ.get('BAURUTRAC_CAPTURE_HOST','127.0.0.1')))
PORT = int(os.environ.get('BAURUTRAC_CAPTURE_PORT','8791'))
if not 1024 <= PORT <= 65535 or PORT in (8788,8790):
    raise ValueError('Porta de captura invalida ou reservada')
if HOST != '127.0.0.1' and os.environ.get('BAURUTRAC_CAPTURE_EXTERNAL') != '1':
    raise ValueError('Captura externa exige autorizacao explicita; mantenha loopback durante testes')
