// Reuse the existing content-changing dual-signed fixture commit.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const assert=require('node:assert/strict');
module.exports=async function cadence({run,root,format,tip,parent,mail,keys,urls,creds,update}) {
    const dir=fs.mkdtempSync(path.join(root,'cadence '+format+' '));
    const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');
    const owner=path.join(dir,'owner.pub');
    fs.writeFileSync(owner,publicKey.export({format:'der',type:'spki'}).subarray(-32));
    const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
    const sign=s=>crypto.sign(null,Buffer.from(s),privateKey).toString('hex');
    const original=fs.readFileSync(mail,'utf8'), start=1800000000, day=86400;
    let seq=0;
    function records({version=1,exception='',scope=urls[0],base=parent,expiry=start+5*day}={}) {
        const policy=['MRML cadence policy v1','mirror-a '+scope,'mirror-b '+urls[1],'ref refs/heads/main',
            ...['commit-ssh','commit-pq','log-pq'].map((k,i)=>k+'-sha256 '+hash(fs.readFileSync(keys[i]))),
            'version '+version,'activation-commit '+base,'activation-utc '+(start-20),'expires-utc '+expiry,'interval-seconds 86400',...exception?[exception]:[],''].join('\n');
        const pub=['MRML daily publication v1','policy-sha256 '+hash(policy),'mailbox-sha256 '+hash(original),'commit '+tip,
            'issued-utc '+start,'expires-utc '+(start+day),''].join('\n');
        const block='MRML cadence cover v1\n'+policy+'policy-signature '+sign(policy)+'\n'+pub+'publication-signature '+sign(pub)+'\nEnd MRML cadence\n';
        return {artifact:original.replace('MRML mailbox manifest v1\n',block+'MRML mailbox manifest v1\n'),
            anchor:['MRML independent cadence anchor v1','policy-sha256 '+hash(policy),'publication-sha256 '+hash(pub),'policy-observed '+(start-10),'clock-floor '+start,''].join('\n')};
    }
    async function check(label,rec,now,pattern,success=true,baseline=rec.anchor,credentials=creds) {
        const n=++seq,file=path.join(dir,n+'.mbox'),anchor=path.join(dir,n+'.anchor');
        fs.writeFileSync(file,rec.artifact);if(baseline)fs.writeFileSync(anchor,baseline);
        const result=await run(['verify-mrml','--cadence',owner,baseline?anchor:'none',String(now),'--fixture-mirrors','0'.repeat(tip.length),tip,'main',file,...keys,path.join(dir,'a'+n),path.join(dir,'b'+n),...urls],credentials.join('\n'));
        assert.equal(result.code===0,success,label+' '+result.msg);assert.match(result.msg,pattern);
        if(credentials===creds&&!label.includes('mirror lag'))assert.match(result.msg,/mirrors agree/);
        console.log('PASS cadence',format,label);
    }
    const daily=records(), stale=/No new verified commit from the author in the past 24 hours\./;
    await check('first run without anchor',daily,start,/freshness unknown: no independent baseline/,true,'');
    await check('missing clock',daily,'unavailable',/freshness unknown: verifier UTC unavailable/);
    await check('stripped cadence with pin',{...daily,artifact:original},start,/pinned signed publication absent/,false);
    await check('old clock after later independent observation',daily,start+80,/clock reversal/,true,daily.anchor.replace('clock-floor '+start,'clock-floor '+(start+day)));
    await check('before expiry',daily,start+day-1,/within signed 24-hour/);
    await check('exact expiry unseen descendant',daily,start+day,stale);
    await check('same frozen mirrors after expiry',daily,start+day+1,stale);
    await check('verifier clock rollback',daily,start-1,/freshness unknown: clock reversal/);
    await check('expired policy',daily,start+5*day,/freshness unknown: cadence policy expired/);
    const pause=records({version:2,exception:'exception '+(start+day+10)+' '+(start+day+20)});
    await check('before exception',pause,start+day+9,stale);
    await check('finite exception',pause,start+day+10,/within a pinned owner-signed exception/);
    await check('exception expiry',pause,start+day+20,stale);
    await check('policy replay',daily,start+day+10,/rollback or mismatch/,false,pause.anchor);
    await check('wrong repository',records({scope:urls[1]}),start,/scope mismatch/,false);
    await check('baseline not advanced',records({base:tip}),start,/did not advance/,false);
    await check('retroactive exception',records({exception:'exception '+(start-15)+' '+(start+day)}),start,/retroactive/,false);
    await check('tampered exception',{...pause,artifact:pause.artifact.replace('exception '+(start+day+10),'exception '+start)},start,/invalid cadence policy signature/,false);
    await check('tampered expiry',{...daily,artifact:daily.artifact.replace('expires-utc '+(start+day)+'\npublication-signature','expires-utc '+(start+day+10)+'\npublication-signature')},start,/invalid publication signature/,false);
    update(1,'refs/heads/main',parent);await check('mirror lag during exception',pause,start+day+10,/freshness unknown: incomplete mirror agreement/,false);
    update(1,'refs/heads/main',tip);
};
