// Run from the checkout root after building the Windows release. Only synthetic fixtures.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
const assert=require('node:assert/strict'),{spawn,spawnSync}=require('node:child_process');
const native=path.resolve('target/mrml-native/windows/release/mrml-git.exe');
const git='C:/Program Files/Git/cmd/git.exe';
const env={...process.env,GIT_CONFIG_GLOBAL:'NUL',GIT_CONFIG_NOSYSTEM:'1',GIT_TERMINAL_PROMPT:'0',
    GIT_AUTHOR_NAME:'Fixture',GIT_COMMITTER_NAME:'Fixture',GIT_AUTHOR_EMAIL:'fixture@example.invalid',GIT_COMMITTER_EMAIL:'fixture@example.invalid',
    GIT_AUTHOR_DATE:'1700000000 +0000',GIT_COMMITTER_DATE:'1700000000 +0000'};
const isolated={...env,PATH:path.join(process.env.SystemRoot,'System32'),MRML_GIT_EXPERIMENTAL_SSH:'1'};
const root=fs.mkdtempSync(path.join(os.tmpdir(),'MRML migration '));
const src=path.join(root,'input'), dest=path.join(root,'first'), notes='refs/notes/mrml-ml-dsa-65-v1';
function run(exe,args,input,expect=true) {
    const r=spawnSync(exe,args,{env:exe===native?isolated:env,input,windowsHide:true,maxBuffer:32*1024*1024});
    assert.equal(r.status===0,expect,args[0]+' '+String(r.stderr)+' '+(expect?'':String(r.stdout)));
    return expect?r.stdout:Buffer.concat([r.stdout,r.stderr]);
}
const stock=(repo,args,input)=>run(git,['-C',repo,...args],input);
const ref=(repo,id)=>String(stock(repo,['rev-parse',id])).trim();
const object=(repo,type,id)=>stock(repo,['cat-file',type,id]);
const digest=b=>crypto.createHash('sha256').update(b).digest('hex');
async function main(){
    const setup=run('pwsh',['-NoProfile','-File','packages/tools/git/tests/windows/signing-session.ps1','-Mailbox','-Format','sha1']).toString();
    const receipt=setup.match(/^PUBLICATION_FIXTURE (.+)$/m)[1].trim(), original=path.join(receipt,'repo 2');
    const [,child,,pair]=fs.readFileSync(path.join(receipt,'reply2-1'),'utf8').trim().split(' ');
    const pins=['allowed-signers','ml-dsa.pub'].map(n=>path.join(original,'.git',pair,n));
    const parent=ref(original,child+'^');
    run(git,['init','-b','main',src]);stock(src,['fetch',original,child,notes+':'+notes]);
    const blob=data=>String(stock(src,['hash-object','-w','--stdin'],data)).trim();
    const tree=lines=>String(stock(src,['mktree'],lines.join('\n')+'\n')).trim();
    const binary=blob(Buffer.from([0,9,255,128,10])), link=blob('bin');const inner=tree(['100755 blob '+binary+'\tbin','120000 blob '+link+'\tlink']);
    const entries=['040000 tree '+inner+'\tinner','100644 blob '+binary+'\tdata.bin'];
    for(let n=0;n<96;n++)entries.push('100644 blob '+blob('data '+n+'\n')+'\tf'+n);
    const top=tree(entries), commit=(parents,msg)=>String(stock(src,['commit-tree',top,...parents.flatMap(p=>['-p',p]),'-m',msg])).trim();
    const side=commit([parent],'side'), merge=commit([child,side],'merge');
    stock(src,['update-ref','refs/heads/main',merge]);stock(src,['update-ref','refs/heads/side',side]);
    stock(src,['tag','-a','v1','-m','tag message',merge]);stock(src,['tag','light',parent]);stock(src,['pack-refs','--all']);
    const args=(...a)=>['migrate-sha256',...a];
    const plan=()=>run(native,args('plan',src,...pins));
    const map=path.join(root,'mapping'),sig=path.join(root,'signature'),key=path.join(root,'attestor');
    const pair2=crypto.generateKeyPairSync('ed25519');
    fs.writeFileSync(key,pair2.publicKey.export({format:'der',type:'spki'}).subarray(-32));
    const manifest=plan();assert.deepEqual(plan(),manifest);fs.writeFileSync(map,manifest);fs.writeFileSync(sig,crypto.sign(null,manifest,pair2.privateKey));
    const convert=dir=>args('fixture',src,dir,map,sig,key,...pins);
    const mapping=new Map([...manifest.toString().matchAll(/^object \S+ (\w+) \w+ (\w+) /gm)].map(m=>[m[1],m[2]]));
    const before=stock(src,['show-ref','--head']);
    const bad=path.join(root,'bad');fs.appendFileSync(map,'edited\n');run(native,convert(bad),undefined,false);assert.ok(!fs.existsSync(bad));
    fs.writeFileSync(map,manifest);const good=fs.readFileSync(sig);fs.writeFileSync(sig,Buffer.alloc(64));run(native,convert(bad),undefined,false);assert.ok(!fs.existsSync(bad));fs.writeFileSync(sig,good);
    run(native,convert(src),undefined,false);run(native,convert(path.join(src,'nested')),undefined,false);
    const gate=path.join(root,'blocked');fs.mkdirSync(gate);fs.writeFileSync(path.join(gate,'sentinel'),'keep');run(native,convert(gate),undefined,false);assert.deepEqual(fs.readdirSync(gate),['sentinel']);
    const gitlink=String(stock(src,['mktree','--missing'],'160000 commit '+child+'\tsub\n')).trim();
    stock(src,['update-ref','refs/tags/gitlink',gitlink]);run(native,convert(bad),undefined,false);assert.ok(!fs.existsSync(bad));assert.match(run(native,args('plan',src,...pins),undefined,false).toString(),/gitlink/);stock(src,['update-ref','-d','refs/tags/gitlink']);
    for (const marker of ['MERGE_HEAD','CHERRY_PICK_HEAD','REVERT_HEAD','REBASE_HEAD','rebase-apply','rebase-merge','sequencer','BISECT_START']) {
        const directory=['rebase-apply','rebase-merge','sequencer'].includes(marker);
        const location=path.join(src,'.git',marker);
        if(directory) fs.mkdirSync(location);
        const file=directory?path.join(location,'todo'):location;
        fs.writeFileSync(file,child+'\n',{flag:'wx'});
        for(const argv of [args('plan',src,...pins),convert(bad)]) {
            assert.match(run(native,argv,undefined,false).toString(),/in-progress Git operation/);
            assert.ok(!fs.existsSync(bad));
            assert.equal(fs.readFileSync(file,'utf8'),child+'\n');
        }
        fs.unlinkSync(file);
        if(directory) fs.rmdirSync(location);
    }
    console.log('PASS plan and conversion preserved eight in-progress operation markers and refused before destination creation');
    const interrupted=path.join(root,'interrupted');
    const proc=spawn(native,convert(interrupted),{env:isolated,windowsHide:true,stdio:'ignore'});
    await new Promise((resolve,reject)=>{const timer=setInterval(()=>{if(fs.existsSync(path.join(interrupted,'pending'))){proc.kill();}},1);proc.once('error',reject);proc.once('close',code=>{clearInterval(timer);try{assert.notEqual(code,0);resolve();}catch(e){reject(e);}});});
    assert.ok(!fs.existsSync(path.join(interrupted,'verified')));run(native,convert(interrupted),undefined,false);
    for(const dst of [dest,path.join(root,'repeat')]){
        run(native,convert(dst));run(native,args('verify',dst,key,...pins));
        const report=run(native,args('verify-log',dst,key,'0'.repeat(40),child,path.join(receipt,'series.mbox'),pins[1],...pins));
        assert.match(String(report),new RegExp('original '+child+' signatures and signed log verified; mapped unsigned '+mapping.get(child)));
        const out=path.join(dst,'verified'),old=path.join(out,'original'),next=path.join(out,'converted');
        assert.deepEqual(fs.readFileSync(path.join(out,'mapping')),manifest);assert.ok(crypto.verify(null,manifest,pair2.publicKey,fs.readFileSync(path.join(out,'signature'))));
        stock(old,['fsck','--strict']);stock(next,['fsck','--strict']);assert.deepEqual(stock(old,['show-ref','--head']),before);
        for(const id of [parent,child]){
            assert.deepEqual(object(old,'commit',id),object(src,'commit',id));stock(old,['-c','gpg.ssh.allowedSignersFile='+pins[0],'verify-commit',id]);
            run(native,['-C',old,'verify-dual',id,...pins]);assert.deepEqual(stock(old,['notes','--ref='+notes,'show',id]),stock(src,['notes','--ref='+notes,'show',id]));
            const raw=object(old,'commit',id), ctx=Buffer.from('mrml.git.ssh-signed-commit.v1'), size=Buffer.alloc(8);
            size.writeBigUInt64BE(BigInt(raw.length));
            const digest=crypto.createHash('sha256').update(ctx).update(Buffer.from([0])).update(size).update(raw).digest();
            const noteId=String(stock(old,['notes','--ref='+notes,'list',id])).trim();
            const note=object(old,'blob',noteId), magic=Buffer.from('MRML-GIT-ML-DSA-65-V1\n');
            assert.deepEqual(note.subarray(0,magic.length),magic);
            const pq=crypto.createPublicKey({format:'der',type:'spki',key:Buffer.concat([Buffer.from('308207b2300b0609608648016503040312038207a100','hex'),fs.readFileSync(pins[1])])});
            assert.ok(crypto.verify(null,digest,{key:pq,context:ctx},note.subarray(magic.length)));
            assert.ok(!object(next,'commit',mapping.get(id)).includes('gpgsig'));
        }
        assert.equal(ref(next,'main^1'),mapping.get(child));assert.equal(ref(next,'main^2'),mapping.get(side));
        assert.equal(ref(next,'v1^{}'),mapping.get(merge));assert.equal(ref(next,'light'),mapping.get(parent));
        assert.deepEqual(stock(next,['ls-tree','-r','--format=%(objectmode) %(path)','main']),stock(src,['ls-tree','-r','--format=%(objectmode) %(path)','main']));
        assert.deepEqual(object(next,'blob',mapping.get(binary)),object(src,'blob',binary));assert.deepEqual(object(next,'blob',mapping.get(link)),object(src,'blob',link));
        fs.appendFileSync(path.join(out,'mapping'),'bad\n');run(native,args('verify',dst,key,...pins),undefined,false);fs.writeFileSync(path.join(out,'mapping'),manifest);
    }
    assert.deepEqual(before,stock(src,['show-ref','--head']));assert.deepEqual(plan(),manifest);
    console.log('PASS native offline plan, archive and dual proofs, reproducible attestation, merge, annotated and lightweight tags, executable/symlink/binary, interruption, malformed mapping, no overwrite',digest(manifest));
}
main().catch(e=>{console.error(e);process.exitCode=1;});
