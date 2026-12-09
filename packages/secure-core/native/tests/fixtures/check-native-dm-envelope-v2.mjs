// Independent deterministic public fixture; never reads owner data or keys.
import {createHash, createHmac} from 'node:crypto';
import {readFileSync} from 'node:fs';
const group = Buffer.alloc(16, 7);
const sender = Buffer.from('10000000000040008000000000000001', 'hex');
const key = Buffer.alloc(32, 9);
const inner = Buffer.from(JSON.stringify({t:'text',id:'019a2b3c-4d5e-7000-8000-000000000001',ts:1760000000000,body:'hello 🌊',mentions:[]}));
const length = Buffer.alloc(4);
length.writeUInt32BE(inner.length);
const frank = createHmac('sha256', key).update(Buffer.from('kachd/native/dm-frank/v1\0')).update(group).update(sender).update(length).update(inner).digest('base64url');
const header = Buffer.from(JSON.stringify({v:2,epoch:1,kind:'app',notify:true,frank}));
const aad = Buffer.concat([Buffer.from('kachd/dh/v1'),createHash('sha256').update(header).digest()]);
const plaintext = Buffer.alloc(256);
plaintext[0]=2; key.copy(plaintext,1); length.copy(plaintext,33); inner.copy(plaintext,37);
const fixture=JSON.parse(readFileSync(new URL('./native-dm-envelope-v2.json',import.meta.url),'utf8'));
if(fixture.syntheticOnly!==true || fixture.header!==header.toString('base64url') || fixture.aad!==aad.toString('base64url') || fixture.plaintext!==plaintext.toString('base64url')) throw new Error('Native envelope public golden fixture mismatch');
console.log(JSON.stringify({nativeEnvelopeProfile:2,nodeCryptoGolden:true,plaintextBytes:plaintext.length}));
