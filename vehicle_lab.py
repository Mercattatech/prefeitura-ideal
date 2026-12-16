"""Simulacao individual isolada; GT06 hipotetico, sem equipamento real."""
import datetime, os, struct, socket
import db
from simulador_gt06 import frame, Stream, decode

def transmit(lat,lon,speed):
    t=datetime.datetime.now(datetime.timezone.utc)
    flags=0x1000 | (0x400 if lat>=0 else 0) | (0x800 if lon<0 else 0)
    gps=frame(0x12,bytes([t.year%100,t.month,t.day,t.hour,t.minute,t.second,0xc8])+struct.pack('>IIBH',round(abs(lat)*1800000),round(abs(lon)*1800000),speed,flags)+bytes(8),2)
    login=frame(1,bytes.fromhex('0000000000000018'),1)
    hb=frame(0x13,bytes([0,4,3,0,1]),3)
    host=os.environ.get('BAURUTRAC_CAPTURE_CONNECT_HOST','127.0.0.1')
    port=int(os.environ.get('BAURUTRAC_CAPTURE_PORT','8791'))
    with socket.create_connection((host,port),timeout=2) as s:
        s.sendall(login+gps+hb); s.shutdown(socket.SHUT_WR); stream=Stream(); received=[]
        while True:
            data=s.recv(4096)
            if not data: break
            received.extend(stream.feed(data))
    if received!=[frame(1,b'',1),frame(0x13,b'',3)]: raise ValueError('ACK nao conferido; verifique INICIAR_ACK_LAB')
    return decode(gps)[0]

def store(path,vehicle,plate,actor,lat,lon,speed,ignition,voltage,signal):
    if not (-90<=lat<=90 and -180<=lon<=180 and 0<=speed<=140 and 0<=voltage<=16 and ignition in ('on','off') and signal in ('online','offline')): raise ValueError('Parametros invalidos')
    result=transmit(lat,lon,speed) if signal=='online' else 'Sem transmissao TCP (falha simulada)'
    with db.lab_conn(path) as c:
        if not db.is_postgres():
            c.execute('CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, recorded TEXT, vehicle INTEGER, plate TEXT, actor TEXT, lat REAL, lon REAL, speed INTEGER, ignition TEXT, voltage REAL, signal TEXT, result TEXT)')
        c.execute('INSERT INTO events(recorded,vehicle,plate,actor,lat,lon,speed,ignition,voltage,signal,result) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(datetime.datetime.now(datetime.timezone.utc).isoformat(),vehicle,plate,actor,lat,lon,speed,ignition,voltage,signal,result))
    return result
