"""Bounded Connect v2 client transport. The session secret never crosses the relay API."""
import base64
import hashlib
import json
import os

import owl_core as oc

CHUNK_BYTES = 4 * 1024 * 1024
MAX_ENVELOPE = 8 * 1024 * 1024
MAX_PLAIN_BYTES = 6 * 1024 * 1024 - 28


def _aad(direction, sequence):
    if direction not in ('request', 'response') or not 0 < int(sequence) <= 9007199254740991:
        raise ValueError('Invalid Connect sequence')
    return f'OWL-Connect-Relay-v2:{direction}:{int(sequence)}'.encode()


def _key(secret, direction):
    raw = bytes.fromhex(secret)
    if len(raw) != 32:
        raise ValueError('Invalid Connect secret')
    return oc.hkdf_sha256(raw, ('OWL-Connect-Relay-v2:' + direction).encode(), 32)


def _encode_value(value):
    path = 1 if isinstance(value,dict) and isinstance(value.get('data'),str) else 2 if isinstance(value,dict) and isinstance(value.get('value'),dict) and isinstance(value['value'].get('data'),str) else 0
    if not path:return json.dumps(value,separators=(',', ':'),ensure_ascii=False).encode()
    encoded=value['data'] if path==1 else value['value']['data']
    if len(encoded)>((CHUNK_BYTES+2)//3)*4:raise ValueError('Connect chunk exceeds its bounded envelope')
    raw=base64.b64decode(encoded,validate=True)
    if len(raw)>CHUNK_BYTES or base64.b64encode(raw).decode()!=encoded:raise ValueError('Invalid Connect binary data')
    metadata={**value,'data':None} if path==1 else {**value,'value':{**value['value'],'data':None}}
    metadata=json.dumps(metadata,separators=(',', ':'),ensure_ascii=False).encode()
    if 12+len(metadata)+len(raw)>MAX_PLAIN_BYTES:raise ValueError('Connect message exceeds its bounded envelope')
    return b'OCR2'+bytes([path,0,0,0])+len(metadata).to_bytes(4,'little')+metadata+raw


def _decode_value(plain):
    if len(plain)>MAX_PLAIN_BYTES:raise ValueError('Connect message exceeds its bounded envelope')
    if plain[:1]!=b'O':return json.loads(plain.decode())
    if len(plain)<12 or plain[:4]!=b'OCR2' or plain[4] not in (1,2) or plain[5:8]!=b'\0\0\0':raise ValueError('Invalid Connect binary framing')
    length=int.from_bytes(plain[8:12],'little')
    if length>len(plain)-12 or len(plain)-12-length>CHUNK_BYTES:raise ValueError('Invalid Connect binary size')
    value=json.loads(plain[12:12+length].decode())
    target=value if plain[4]==1 else value.get('value') if isinstance(value,dict) else None
    if not isinstance(target,dict) or 'data' not in target or target['data'] is not None:raise ValueError('Invalid Connect binary target')
    target['data']=base64.b64encode(plain[12+length:]).decode()
    return value


def seal(secret, direction, sequence, value, nonce=None):
    plain = _encode_value(value)
    if len(plain) > MAX_PLAIN_BYTES:
        raise ValueError('Connect message exceeds its bounded envelope')
    nonce = nonce if nonce is not None else os.urandom(12)
    return base64.b64encode(nonce + oc.aes_gcm_encrypt(_key(secret, direction), nonce, plain,
                                                     _aad(direction, sequence))).decode()


def open_message(secret, direction, sequence, cipher):
    if not isinstance(cipher, str) or len(cipher) > MAX_ENVELOPE:
        raise ValueError('Invalid Connect envelope')
    raw = base64.b64decode(cipher, validate=True)
    if len(raw) < 28 or base64.b64encode(raw).decode() != cipher:
        raise ValueError('Invalid Connect envelope')
    plain = oc.aes_gcm_decrypt(_key(secret, direction), raw[:12], raw[12:-16], raw[-16:],
                               _aad(direction, sequence))
    return _decode_value(plain)
