"""Laboratorio offline: variante GT06 classica, dados ficticios, sem rede ou banco."""
from gt06_lab import crc16, analyze
import struct

def frame(kind, payload, serial, wide=False):
    body=bytes([kind])+payload+serial.to_bytes(2,'big')
    length=(len(body)+2).to_bytes(2 if wide else 1,'big')
    core=length+body
    return (b'\x79\x79' if wide else b'\x78\x78')+core+crc16(core).to_bytes(2,'big')+b'\r\n'

class Stream:
    def __init__(self): self.buf=bytearray()
    def feed(self,data):
        self.buf.extend(data)
        if len(self.buf)>65536: raise ValueError('Limite de buffer')
        out=[]
        while len(self.buf)>=3:
            if self.buf[:2] not in (b'\x78\x78',b'\x79\x79'):
                del self.buf[0]; continue
            n=1 if self.buf[0]==0x78 else 2
            if len(self.buf)<2+n: break
            size=int.from_bytes(self.buf[2:2+n],'big')
            if not 5<=size<=4096: del self.buf[0]; continue
            end=2+n+size+2
            if len(self.buf)<end: break
            out.append(bytes(self.buf[:end])); del self.buf[:end]
        return out

def decode(data):
    result=analyze(data)
    if not result.startswith('GT06 candidato:'): return result,None
    n=1 if data[0]==0x78 else 2
    kind=data[2+n]; payload=data[3+n:-6]; serial=int.from_bytes(data[-6:-4],'big')
    ack=None
    if kind==1 and len(payload)==8:
        imei=payload.hex()
        if not imei.isdecimal() or imei[0]!='0': return 'Login BCD invalido',None
        result='Login ficticio IMEI '+imei[1:]; ack=frame(kind,b'',serial,data[0]==0x79)
    elif kind==0x12 and len(payload)==26:
        lat,lon,speed,course=struct.unpack('>IIBH',payload[7:18]); lat/=1800000; lon/=1800000
        if not course&0x400: lat=-lat
        if course&0x800: lon=-lon
        if abs(lat)>90 or abs(lon)>180: return 'Coordenadas invalidas',None
        result=f'GPS ficticio: {lat:.6f}, {lon:.6f}; {speed} km/h; fix={bool(course&0x1000)}'
    elif kind==0x13 and len(payload)==5:
        result='Heartbeat ficticio: status '+payload.hex(' '); ack=frame(kind,b'',serial,data[0]==0x79)
    else: result+='; variante/payload nao interpretado'
    return result,ack

def main():
    login=frame(1,bytes.fromhex('0000000000000018'),1)
    gps=frame(0x12,bytes([26,12,13,21,0,0,0xc8])+struct.pack('>IIBH',40166100,88305660,25,0x1800)+bytes(8),2)
    heartbeat=frame(0x13,bytes([0,4,3,0,1]),3)
    bad=bytearray(login); bad[-3]^=1
    stream=Stream(); assert stream.feed(login[:4])==[]
    frames=stream.feed(login[4:]+gps+heartbeat+bad)
    assert frames==[login,gps,heartbeat,bytes(bad)]
    assert crc16(b'123456789')==0x906e
    assert decode(login)[1] and decode(heartbeat)[1] and decode(gps)[1] is None and decode(bytes(bad))[1] is None
    assert 'CRC invalido' in decode(bytes(bad))[0]
    assert 'GPS ficticio' in decode(gps)[0]
    print('BAURUTRAC 0.14.8 - LABORATORIO OFFLINE / SIMULACAO')
    for item in frames:
        result,ack=decode(item); print('\nRX ficticio:',item.hex(' ').upper()); print(result)
        if ack: print('ACK calculado (NAO ENVIADO):',ack.hex(' ').upper())
    print('\nOK: CRC, fragmentacao, concatenacao, login, GPS, heartbeat e rejeicao CRC.')
    print('Nenhuma rede ou banco operacional utilizado. Variante real J16 nao confirmada.')
if __name__=='__main__': main()
