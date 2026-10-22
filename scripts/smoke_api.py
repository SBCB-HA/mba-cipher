#!/usr/bin/env python3
"""End-to-end HTTP checks against a running M.B.A Spring Boot backend."""
import json
import sys
import urllib.request
import urllib.error

BASE=sys.argv[1] if len(sys.argv)>1 else 'http://127.0.0.1:8080'

def call(path,payload=None):
    req=urllib.request.Request(BASE+path,data=None if payload is None else json.dumps(payload,ensure_ascii=False).encode(),headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=20) as response:return json.load(response)

def execute(name,text,options,operation='ENCRYPT'):
    return call('/api/crypto/'+name,{'operation':operation,'input':text,'options':options})

assert call('/api/health')['status']=='ok'
fixtures=[
    ('caesar','HELLO, WORLD!',{'k':'3'},'KHOOR, ZRUOG!'),
    ('vigenere','HELLO',{'key':'KEY'},'RIJVS'),
    ('playfair','INSTRUMENTS',{'key':'MONARCHY'},'GATLMZCLRQXA'),
    ('affine','HELLO',{'a':'5','b':'8'},'RCLLA'),
    ('transposition','ATTACK',{'key':'3 1 2','padding':'true'},'TKAATC'),
    ('hill','HI',{'matrix':'3 3; 2 5'},'TC'),
    ('des','0123456789ABCDEF',{'key':'133457799BBCDFF1','format':'HEX','mode':'ECB','padding':'NoPadding'},'85E813540F0AB405'),
    ('rsa','65',{'p':'61','q':'53','e':'17'},'2790')
]
for name,text,options,expected in fixtures:
    result=execute(name,text,options)
    assert result['result']==expected,(name,result)
    recovered=execute(name,expected,options,'DECRYPT')['result']
    assert recovered==(text+'X' if name=='playfair' else text),(name,recovered)
    print('PASS',name,'known vector and decryption')
r=execute('dh','HELLO',{'p':'23','g':'5','a':'6','b':'15'},'EXCHANGE')
assert r['details']['secretA']==r['details']['secretB']=='2'
assert r['details']['caesarDemo']=='JGNNQ'
print('PASS dh shared secret and Caesar demo')
keys=call('/api/keys/rsa',{})
message='M.B.A — Tiếng Việt'
options={'rsaMode':'text',**keys}
encrypted=execute('rsa',message,options)['result']
assert execute('rsa',encrypted,options,'DECRYPT')['result']==message
signature=execute('rsa',message,options,'SIGN')['result']
assert execute('rsa',message,{**options,'signature':signature},'VERIFY')['details']['valid']
assert not execute('rsa',message+'!',{**options,'signature':signature},'VERIFY')['details']['valid']
print('PASS RSA OAEP UTF-8 and PSS tamper detection')
try:
    execute('affine','HELLO',{'a':'13','b':'8'})
    raise AssertionError('Invalid affine key accepted')
except urllib.error.HTTPError as e:
    assert e.code==400
    error=json.load(e)
    assert error['field']=='a' and error['message']
print('PASS invalid key returns structured HTTP 400')
print('All HTTP smoke checks passed.')
