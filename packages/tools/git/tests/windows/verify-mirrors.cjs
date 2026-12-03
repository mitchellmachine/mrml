const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), h2 = require('node:http2');
const {randomBytes} = require('node:crypto');
const {spawnSync} = require('node:child_process');

module.exports = async function verifyMirrors({root, git, run, fixture, format, tls}) {
    const source = path.join(fixture,'repo 2'), notes='refs/notes/mrml-ml-dsa-65-v1';
    const mail = path.join(fixture,'series.mbox');
    const [,tip,,pair] = fs.readFileSync(path.join(fixture,'reply2-1'),'utf8').trim().split(' ');
    const keys = ['allowed-signers','ml-dsa.pub','ml-dsa.pub'].map(n=>path.join(source,'.git',pair,n));
    function stock(args,input) {
        const env={...process.env,GIT_PROTOCOL:'version=2',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'NUL'};
        const r=spawnSync(git,args,{input,cwd:root,env,windowsHide:true,maxBuffer:16*1024*1024});
        assert.equal(r.status,0,r.stderr.toString());return r.stdout;
    }
    const stores=[], servers=[], urls=[], creds=[];
    let serial=0;
    try {
        for(let i=0;i<2;i++) {
            const bare=path.join(root,'mirror '+format+' '+i+'.git');
            stock(['clone','--bare','--no-local',source,bare]);
            stock(['-C',bare,'fetch',source,notes+':'+notes]);
            stock(['-C',bare,'fetch',source,tip]);
            stock(['-C',bare,'update-ref','refs/heads/main',tip]);
            stores.push(bare);
            const token=randomBytes(32).toString('hex');creds.push(token);
            const server=h2.createSecureServer(tls);servers.push(server);
            server.on('stream',(s,headers)=>{
                s.on('error',()=>{});
                const discovery=headers[':path']==='/fixture/mirror.git/info/refs?service=git-upload-pack';
                const call=headers[':path']==='/fixture/mirror.git/git-upload-pack';
                if(headers.authorization!=='Bearer '+token || !(discovery||call)) {s.respond({':status':403});s.end();return;}
                const chunks=[];s.on('data',b=>chunks.push(b));
                s.on('end',()=>{
                    const data=stock(['upload-pack','--stateless-rpc',...(discovery?['--advertise-refs']:[]),bare],Buffer.concat(chunks));
                    s.respond({':status':200,'content-type':'application/x-git-upload-pack-'+(discovery?'advertisement':'result')});
                    s.end(data);
                });
            });
            await new Promise((resolve,reject)=>server.once('error',reject).listen(0,'127.0.0.1',resolve));
            urls.push('https://localhost:'+server.address().port+'/fixture/mirror.git');
        }
        const parent=stock(['-C',source,'rev-parse',tip+'^']).toString().trim();
        const update=(i,ref,id)=>stock(['-C',stores[i],'update-ref',ref,id]);
        async function check(label,pass,pattern,credentials=creds,artifact=mail,roots=keys,offline=false) {
            const paths=[0,1].map(i=>path.join(root,'snapshot '+format+' '+(++serial)+' '+i));
            const r=await run(['verify-mrml','--fixture-mirrors','0'.repeat(tip.length),tip,'main',artifact,...roots,...paths,...urls],credentials.join('\n'));
            assert.equal(r.code===0,pass,label+' '+r.msg);assert.match(r.msg,pattern);if(!offline)assert.match(r.msg,/freshness unknown/);
            console.log('PASS native mirror '+format+' '+label);
        }
        await check('agreement',true,/mirrors agree/);
        await require('./cadence.cjs')({run,root,format,tip,parent,mail,keys,urls,creds,update});
        update(1,'refs/heads/main',parent);await check('lag',false,/mirror lag/);
        update(0,'refs/heads/main',parent);await check('both stale',false,/both mirrors behind/);
        update(0,'refs/heads/main',tip);update(1,'refs/heads/main',tip);
        const fork=stock(['-C',stores[1],'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit-tree',tip+'^{tree}','-p',parent,'-m','fork']).toString().trim();
        update(1,'refs/heads/main',fork);await check('divergence',false,/diverged from authenticated manifest/);
        update(1,'refs/heads/main',tip);
        await check('unavailable credentials',false,/mirror comparison incomplete/,[creds[0],creds[0]]);
        const proof=stock(['-C',source,'rev-parse',notes]).toString().trim();
        stock(['-C',stores[1],'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','notes','--ref='+notes,'remove',parent]);
        await check('historical proof missing',false,new RegExp(parent+': missing proof'));
        update(1,notes,proof);
        const otherProof=stock(['-C',stores[1],'notes','--ref='+notes,'list',tip]).toString().trim();
        stock(['-C',stores[1],'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','notes','--ref='+notes,'add','-f','-C',otherProof,parent]);
        await check('transplanted historical proof',false,/invalid signature or unauthorized signer/);
        update(1,notes,proof);
        const tampered=path.join(root,format+'-tampered.mbox');
        fs.writeFileSync(tampered,fs.readFileSync(mail,'utf8').replace('fixture 1 1','fixture X X'));
        await check('tampered manifest',false,/attestation|invalid/i,creds,tampered,keys,true);
        const wrong=path.join(root,format+'-wrong-pq.pub');
        fs.writeFileSync(wrong,randomBytes(fs.statSync(keys[1]).size));
        await check('wrong original signer',false,/invalid|incomplete/i,creds,mail,[keys[0],wrong,keys[2]],true);
        stock(['-C',stores[1],'update-ref','-d',notes]);await check('proof ref missing',false,/missing proof ref/);
    } finally {for(const s of servers)s.close();}
};
