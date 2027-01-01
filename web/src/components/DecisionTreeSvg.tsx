import type {Tier1LeafClass,TraceStep,Tree,TreeNode} from '../engine/ogTypes';
export interface DecisionTreeSvgProps{tree:Tree;activeTrace:readonly TraceStep[]|{path:readonly TraceStep[];leafIndex?:number}|null;featureNames:readonly string[];reached:boolean;leafClasses?:readonly number[]|Readonly<Record<number,number>>|ReadonlyMap<number,number>|null;locale?:'en'|'vi';}
const OFF='Offline Reference — Not Reached on This Packet';
const LC=['ESCALATE','CLEAR_BENIGN','CLEAR_ATTACK'] as const;
const LS:Array<[string,string]>=[['#FFFBEB','#B45309'],['#F0FDF4','#15803D'],['#FEF2F2','#B91C1C']];
const K='#0F172A',L='#D4D4D8';
const SW=92,NW=84,NH=36,RH=64,PX=52;
interface LN{i:number;n:TreeNode;s:number;d:number;lf:boolean}
function leafAt(cs:DecisionTreeSvgProps['leafClasses'],i:number):Tier1LeafClass|undefined{
if(!cs)return;
const v=Array.isArray(cs)?cs[i]:(cs as ReadonlyMap<number,number>).get?.(i)??(cs as Readonly<Record<number,number>>)[i];
return v===0||v===1||v===2?v:undefined;}
export function DecisionTreeSvg({tree:tr,activeTrace:at,featureNames:FN,reached:rc,leafClasses:lc,locale:lo='en'}:DecisionTreeSvgProps){
const vi=lo==='vi',ns=tr?.nodes??[],rt=typeof tr?.root==='number'?tr.root:-1;
const hasPath=(x:DecisionTreeSvgProps['activeTrace']):x is {path:readonly TraceStep[];leafIndex?:number}=>x!==null&&'path'in x;
const ps:readonly TraceStep[]=hasPath(at)?at.path:(at as readonly TraceStep[]|null)??[];
const li=hasPath(at)?at.leafIndex:undefined;
const lay:LN[]=[],ed:Array<{from:number;to:number;side:'left'|'right'}>=[];
let sl=0,md=0;
const visit=(i:number,d:number):number|null=>{
if(!Number.isInteger(i)||i<0||i>=ns.length||lay.some(n=>n.i===i))return null;
const nd=ns[i];if(!nd||!Number.isFinite(nd.feature))return null;
md=Math.max(md,d);
const lf=nd.feature<0,r:LN={i,n:nd,s:-1,d,lf};lay.push(r);
if(lf||d>=12){r.s=sl++;return r.s;}
const l=visit(nd.left,d+1);if(l!==null)ed.push({from:i,to:nd.left,side:'left'});
const r2=visit(nd.right,d+1);if(r2!==null)ed.push({from:i,to:nd.right,side:'right'});
r.s=l!==null&&r2!==null?(l+r2)/2:(l??r2??sl++);
return r.s;};
visit(rt,0);
const bm=new Map<number,LN>(lay.map(n=>[n.i,n] as const));
const ord:number[]=[];
const mk=(i:number)=>{if(bm.has(i)&&!ord.includes(i))ord.push(i);};
ps.forEach(s2=>mk(s2.nodeIdx));
if(typeof li==='number')mk(li);
if(ord.length>0){const la=bm.get(ord[ord.length-1]);if(la?.lf===false){const st=ps[ps.length-1];mk(st?(st.direction==='left'?la.n.left:la.n.right):-1);}}
else if(bm.get(rt)?.lf)mk(rt);
const tp=rc?16:42,bw=OFF.length*6.6+20,wd=Math.max(PX*2+Math.max(0,sl-1)*SW,rc?0:bw+16,160),ht=lay.length===0?72:tp+(md+1)*RH+10;
const cx=(n:LN)=>PX+n.s*SW,cy=(n:LN)=>tp+n.d*RH+NH/2;
return <svg role="img" aria-label={`${vi?'Cây quyết định':'Decision tree'}: ${ord.join(' → ')||'—'}`} data-testid="decision-tree-svg" data-active-nodes={ord.join(',')} data-reached={String(rc)} viewBox={`0 0 ${wd} ${ht}`}>
{!rc?<text x={8+bw/2} y={22} textAnchor="middle" fontSize={11} fill="#52525B">{OFF}</text>:null}
{lay.length===0?<text x={wd/2} y={ht/2+4} textAnchor="middle" fill="#A1A1AA">—</text>:<>
{ed.map(e=>{const a=bm.get(e.from)!,b=bm.get(e.to)!,on=ord.includes(e.from)&&ord.includes(e.to),mx=(cx(a)+cx(b))/2,my=(cy(a)+cy(b))/2,tf=e.side==='left'?'T':'F';return <g key={`${e.from}->${e.to}`}><line x1={cx(a)} y1={cy(a)+NH/2} x2={cx(b)} y2={cy(b)-NH/2} stroke={on?K:L} strokeWidth={on?2:1}/><text data-branch={e.side} data-branch-label={tf} x={mx+(e.side==='left'?-10:10)} y={my+3} textAnchor="middle" fontSize={10} fontWeight={700} fill={on?K:'#71717A'}>{tf}</text></g>;})}
{lay.map(n=>{const on=ord.includes(n.i),cl=n.lf?leafAt(lc,n.i):undefined,sm=cl!==undefined?LS[cl]:undefined;let l1:string,l2:string;
if(n.lf){l1=cl!==undefined?LC[cl]:`${vi?'lá':'leaf'} ${n.i}`;l2=`${vi?'điểm':'score'} ${n.n.leaf_score}`;}
else{const nm=FN?.[n.n.feature]??`f${n.n.feature}`;l1=`f${n.n.feature}<=${n.n.threshold}`;l2=nm.length>14?`${nm.slice(0,13)}…`:nm;}
return <g key={n.i} data-node-index={n.i} data-active={on?'true':'false'}><rect x={cx(n)-NW/2} y={cy(n)-NH/2} width={NW} height={NH} rx={8} fill={sm?sm[0]:'#FFF'} stroke={on?K:sm?sm[1]:L} strokeWidth={on?2:1} strokeDasharray={rc?undefined:'5 3'}/><text x={cx(n)} y={cy(n)} textAnchor="middle" fill="#18181B"><tspan x={cx(n)} dy={-7} fontSize={10} fontWeight={on?700:400}>{l1}</tspan><tspan x={cx(n)} dy={16} fontSize={9} fill="#71717A">{l2}</tspan></text></g>;})}
</>}
</svg>;}
