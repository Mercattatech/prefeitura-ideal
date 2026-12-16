"""Offline experimental analysis; never sends ACK or writes positions."""
import csv, argparse, datetime
from pathlib import Path

def crc16(data):
    crc=0xffff
    for b in data:
        crc ^= b
        for _ in range(8): crc=(crc>>1)^0x8408 if crc&1 else crc>>1
    return crc^0xffff

def analyze(data):
    if data.startswith(b'BAURUTRAC_TESTE_ARTIFICIAL'): return 'Artificial; nao e GT06'
    if data[:2] not in (b'\x78\x78',b'\x79\x79'): return 'Prefixo nao identificado'
    n=1 if data[:2]==b'\x78\x78' else 2
    if len(data)<2+n: return 'Fragmento incompleto'
    length=int.from_bytes(data[2:2+n],'big'); end=2+n+length+2
    if length<5: return 'Comprimento invalido'
    if len(data)<end: return 'Fragmento incompleto; nao validar'
    if len(data)>end: return 'Dados adicionais; requer remontagem TCP'
    if data[-2:]!=b'\r\n': return 'Terminador invalido'
    if crc16(data[2:-4])!=int.from_bytes(data[-4:-2],'big'): return 'CRC invalido'
    p=data[2+n]; label={1:'Login',0x12:'Localizacao',0x13:'Heartbeat/status',0x16:'Alarme',0x22:'Localizacao variante'}.get(p,'Tipo desconhecido')
    return f'GT06 candidato: {label} (0x{p:02X}); comprimento e CRC coerentes; origem nao autenticada'

def import_csv(source, target):
    # Separate report, never insert into either database.
    source,target=Path(source),Path(target)
    if source.resolve()==target.resolve(): raise ValueError('Use outro arquivo de saida')
    if source.stat().st_size>20_000_000: raise ValueError('Limite de 20 MB')
    with source.open(encoding='utf-8-sig',newline='') as f:
        reader=csv.DictReader(f,delimiter=';'); required={'Horário de Brasília','Origem','Evento','Bytes','Hexadecimal'}
        if not required.issubset(reader.fieldnames or []): raise ValueError('CSV de captura incompatível')
        rows=[]
        for r in reader:
            if len(rows)>=2000: raise ValueError('Limite de 2000 eventos')
            data=bytes.fromhex(r['Hexadecimal']); size=int(r['Bytes'])
            if size!=len(data) or size>4096: raise ValueError('Tamanho inconsistente')
            def safe(s): return "'"+s if s.lstrip().startswith(('=','+','-','@')) else s
            rows.append([safe(r[k]) for k in ['Horário de Brasília','Origem','Evento']]+[size,data.hex(' ').upper(),'Importado - origem nao verificada',analyze(data) if data else 'Evento sem dados'])
    with target.open('x',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f,delimiter=';'); w.writerow(['Horario','Origem','Evento','Bytes','Hexadecimal','Procedencia','Analise']); w.writerows(rows)
    return len(rows)

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('entrada'); p.add_argument('saida'); a=p.parse_args(); print(import_csv(a.entrada,a.saida),'eventos analisados')
