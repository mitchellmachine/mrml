// Called by signing-session.ps1 -Mailbox after the broker seals a disposable history.
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {spawnSync}=require('node:child_process');
const [repo,format,base,tip,ssh,pq]=process.argv.slice(2);
const native=path.resolve('target/mrml-native/windows/release/mrml-git.exe');
const git='C:/Program Files/Git/cmd/git.exe';
const root=path.dirname(repo), empty=path.join(root,'isolated receiver'), stock=path.join(root,'stock receiver');
fs.mkdirSync(empty);
const mail=path.join(root,'series.mbox');
const pins=[ssh,pq,pq], zero='0'.repeat(tip.length);
function invoke(exe,args,input,cwd=root){
    const env={...process.env,GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'NUL',MRML_GIT_EXPERIMENTAL_SSH:'1'};
    if(exe===native)env.PATH=path.join(process.env.SystemRoot,'System32');
    return spawnSync(exe,args,{env,cwd,input,encoding:'utf8',maxBuffer:16*1024*1024,windowsHide:true});
}
function ok(exe,args,cwd=root){const r=invoke(exe,args,undefined,cwd);assert.equal(r.status,0,r.stderr+r.stdout);return r.stdout.trim();}
function bad(args){const r=invoke(native,args,undefined,empty);assert.notEqual(r.status,0,'unexpected acceptance');}
function verify(file,select='all',roots=pins){return ['verify-mailbox','--verified',zero,tip,select,file,...roots];}
ok(native,['-C',repo,'format-patch','--verified',zero,tip,path.join(repo,'.git','mailbox-'+zero+'-'+tip+'.sig'),mail,...pins]);
const original=fs.readFileSync(mail,'utf8');
const all=ok(native,verify(mail),empty);
assert.ok(all.includes(base)&&all.includes(tip));assert.ok(!ok(native,verify(mail,base),empty).includes(tip));
assert.equal(fs.readdirSync(empty).length,0);
const header='MRML mailbox manifest v1\n';
const [prefix,rest]=original.split(header);
const m=/^Attestation\n((?: [a-f0-9]+\n)+)/.exec(rest);
const signature=Buffer.from(m[1].replace(/\s/g,''),'hex');
const body=Buffer.from(prefix+header+rest.slice(m[0].length));
const domain=Buffer.from('mrml.git.verified-mailbox.v1'),size=Buffer.alloc(8);
size.writeBigUInt64BE(BigInt(body.length));
const digest=crypto.createHash('sha256').update(domain).update(Buffer.from([0])).update(size).update(body).digest();
const key=crypto.createPublicKey({format:'der',type:'spki',key:Buffer.concat([Buffer.from('308207b2300b0609608648016503040312038207a100','hex'),fs.readFileSync(pq)])});
assert.ok(crypto.verify(null,digest,{key,context:domain},signature));
const records=[...original.matchAll(/^(Log [^\n]+\nOriginal\n(?: [a-f0-9]+\n)+Proof\n(?: [a-f0-9]+\n)+)/gm)].map(m=>m[0]);
assert.equal(records.length,2);
for(const [i,r] of records.entries()){
    const [,raw,proof]=/Original\n((?: [a-f0-9]+\n)+)Proof\n((?: [a-f0-9]+\n)+)/.exec(r);
    const id=i?tip:base, bytes=Buffer.from(raw.replace(/\s/g,''),'hex');
    assert.deepEqual(bytes,Buffer.from(ok(git,['-C',repo,'cat-file','commit',id])+'\n'));
    ok(git,['-C',repo,'-c','gpg.ssh.allowedSignersFile='+ssh,'verify-commit',id]);
    const ctx=Buffer.from('mrml.git.ssh-signed-commit.v1');size.writeBigUInt64BE(BigInt(bytes.length));
    const hash=crypto.createHash('sha256').update(ctx).update(Buffer.from([0])).update(size).update(bytes).digest();
    const signed=Buffer.from(proof.replace(/\s/g,''),'hex');
    assert.ok(crypto.verify(null,hash,{key,context:ctx},signed.subarray(Buffer.byteLength('MRML-GIT-ML-DSA-65-V1\n'))));
}
const wrong=path.join(root,'wrong.pub');fs.writeFileSync(wrong,crypto.randomBytes(1952));
bad(verify(mail,'all',[ssh,wrong,pq]));bad(verify(mail,'all',[ssh,pq,wrong]));
for(const [name,modified] of Object.entries({
    subject:original.replace('Log '+base,'Log '+tip),time:original.replace(/(Log \S+ )\d+/,'$1'+'0000'),
    edited:original.replace('fixture 1 1','edited subject'),omitted:original.replace(records[0],''),
    duplicate:original.replace(records[0],records[0]+records[0]),order:original.replace(records.join(''),records.slice().reverse().join('')),
    payload:original.replace('+first fixture line','+changed text'),missingProof:original.replace(/Proof\n [a-f0-9]+\n/,'Proof\n'),
    swappedProof:original.replace(records[0].split('Proof\n')[1],records[1].split('Proof\n')[1]),
    unsigned:original.replace('Attestation\n','No attestation\n'),format:original.replace('Format '+format,'Format wrong'),
    extra:original+'trailing data'
})){
    assert.notEqual(modified,original,name);const p=path.join(root,name+'.mbox');fs.writeFileSync(p,modified);bad(verify(p));
}
ok(native,['init','--object-format='+format,empty]);
const before=ok(git,['-C',empty,'for-each-ref']);
const originalHead=fs.readFileSync(path.join(empty,'.git','HEAD'),'utf8');
bad(['-C',empty,'am','--verified',zero,tip,'imported',mail,...pins]);
bad(['-C',empty,'am','--disposable-unsigned',zero,tip,'imported',mail,...pins]);
assert.equal(ok(git,['-C',empty,'for-each-ref']),before);
assert.equal(fs.readFileSync(path.join(empty,'.git','HEAD'),'utf8'),originalHead);
assert.deepEqual(fs.readdirSync(empty),['.git']);assert.ok(!fs.existsSync(path.join(empty,'.git','index')));
const discarded=path.join(root,'unsigned disposable receiver');
assert.match(ok(native,['-C',discarded,'am','--disposable-unsigned',zero,tip,'imported',mail,...pins]),/DISPOSABLE INTEROPERABILITY ONLY/);
ok(git,['init','--object-format='+format,stock]);
ok(git,['-C',stock,'-c','user.name=Oracle','-c','user.email=oracle@example.invalid','am','--empty=drop',mail]);
for(const [dest,ref] of [[discarded,'imported'],[stock,'HEAD']]){
    assert.equal(ok(git,['-C',dest,'rev-parse',ref+'^{tree}']),ok(git,['-C',repo,'rev-parse',tip+'^{tree}']));
    assert.equal(ok(git,['-C',dest,'log','--format=%s','--reverse',ref]),'fixture 1 1\nfixture 2 1');
    assert.notEqual(ok(git,['-C',dest,'rev-parse',ref]),tip);
    assert.ok(!ok(git,['-C',dest,'cat-file','commit',ref]).includes('gpgsig'));
    assert.equal(ok(git,['-C',dest,'ls-tree','--name-only',ref]),'change.txt');
    ok(git,['-C',dest,'fsck','--strict']);
}
console.log('PASS offline verification, independent original/manifest signatures, tamper controls, native and stock am',format,base,tip);
