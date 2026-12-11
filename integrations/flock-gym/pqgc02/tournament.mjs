import {readFileSync,lstatSync,realpathSync} from "node:fs";
import {resolve,sep,dirname} from "node:path";
import {fileURLToPath} from "node:url";
import {createHash} from "node:crypto";
import {execFileSync} from "node:child_process";
import {must,frontier,screen,assess,rank,selftest} from "./core.mjs";
const here=dirname(fileURLToPath(import.meta.url)),root=resolve(here,"../../.."),sha=b=>createHash("sha256").update(b).digest("hex");
function bytes(p,max=16*1024*1024){const s=lstatSync(p);must(s.isFile()&&!s.isSymbolicLink()&&s.size<=max,"bounded regular file "+p);return readFileSync(p)}
function parse(b){const t=b.toString("utf8"),v=JSON.parse(t);must(t===JSON.stringify(v,null,2)+"\n","canonical JSON required");return v}
const read=p=>parse(bytes(p)),reg=read(resolve(here,"tournament.json")),lock=read(resolve(here,"fixed-development-lock.json"));
function fileUnder(base,p){const start=realpathSync(base);let at=start;for(const x of p.split("/")){must(x&&x!=="."&&x!=="..","path");at=resolve(at,x);must(!lstatSync(at).isSymbolicLink(),"symlink")}must(realpathSync(at).startsWith(start+sep),"path escape");return bytes(at)}
function audit(){for(const f of reg.baseline.sources){const data=execFileSync("git",["show",reg.baseline.archive_commit+":"+f.path],{cwd:root,maxBuffer:16*1024*1024});must(sha(data)===f.sha256,"pinned baseline "+f.path);must(createHash("sha1").update("blob "+data.length+"\0").update(data).digest("hex")===f.git_blob,"baseline blob")}const c=reg.baseline.components;must(c.reduce((a,x)=>a+x.ands,0)===reg.baseline.ands&&c.reduce((a,x)=>a+x.gates,0)===reg.baseline.gates&&c.reduce((a,x)=>a+x.ciphertext_bytes,0)===reg.baseline.ciphertext_bytes&&c.every(x=>x.ciphertext_bytes===16*x.ands),"baseline ledger");return{status:"FROZEN_BASELINE_AUDIT_PASS",files:reg.baseline.sources.length,tests:selftest(reg,lock),fresh_full_garble:false}}
function assessFiles(lp,rp,base){const b=bytes(lp),q=read(rp),out=assess(reg,parse(b),q,sha(b));let total=0;for(const e of q.evidence){const a=fileUnder(base,e.path);total+=a.length;must(total<=64*1024*1024,"aggregate cap");must(sha(a)===e.sha256,"evidence digest "+e.path)}return{...out,evidence_files_checked:q.evidence.length}}
try{const [cmd,...a]=process.argv.slice(2);let out;
if(cmd==="audit"&&!a.length)out=audit();
else if(cmd==="selftest"&&!a.length)out=selftest(reg,lock);
else if(cmd==="frontier"&&!a.length)out=frontier(reg);
else if(cmd==="plan"&&!a.length)out={budgets:reg.budgets,entrants:reg.entrants,reference_pins:reg.reference_pins};
else if(cmd==="screen"&&a.length===1)out=screen(reg,read(a[0]));
else if(cmd==="assess"&&a.length===3)out=assessFiles(...a);
else if(cmd==="leaderboard"&&a.length>=3&&a.length%3===0){const rows=[];for(let i=0;i<a.length;i+=3)rows.push(assessFiles(...a.slice(i,i+3)));out=rank(rows)}
else throw Error("usage: tournament.mjs audit|selftest|frontier|plan|screen REPLACEMENTS.json|assess LOCK RESULT EVIDENCE_ROOT|leaderboard (LOCK RESULT ROOT)+");
console.log(JSON.stringify(out,null,2))}catch(e){console.error(JSON.stringify({status:"BLOCKED",reason:String(e.message)}));process.exitCode=2}
