'use strict'
const $=id=>document.getElementById(id),esc=x=>String(x??'').replace(/[&<>"']/g,k=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[k]))
const tabs=['总览','策略组','节点测速','订阅管理','分流规则','连接','运行记录','DNS 与广告过滤']
let s,tab=0,mode='gist',timer,pending=false,prev,points=[],order=false,filter='',draft
const time=t=>t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false}):'暂无记录'
function bytes(x){let i=0;while(x>=1024&&i<3){x/=1024;i++}return x.toFixed(i?1:0)+' '+['B','KiB','MiB','GiB'][i]}
function msg(t){clearTimeout(timer);$('toast').hidden=false;$('toast').textContent=t;timer=setTimeout(()=>$('toast').hidden=true,4300)}
async function request(Action,args={}){
 const res=await fetch('./',{method:'POST',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify({...args,Action,CSRF:document.querySelector('meta[name=hs]').content})})
 if(!res.ok)throw Error('会话已失效或服务重启，请刷新页面')
 const x=await res.json();if(x.error)throw Error(x.error);return x
}
const btn=(act,text,i='',cls='')=>`<button class="${cls}" data-act="${act}" data-i="${i}">${esc(text)}</button>`
const options=(a,v)=>a.map(x=>`<option ${x===v?'selected':''}>${esc(x)}</option>`).join('')
const row=(k,v)=>`<div class="bar list"><span class="muted">${esc(k)}</span><b>${esc(v)}</b></div>`
const metric=(k,v)=>`<article><small>${k}</small><div class="big">${v}</div></article>`
const modes={gist:'签名 Gist',url:'在线订阅',local:'本地导入'}
const sync=()=>s.mode&&s.mode!=='local'?btn('sync','立即同步'):''
function chart(){
 const peak=Math.max(1024,...points.flat())
 return `<svg viewBox="0 0 720 92" preserveAspectRatio="none" aria-label="最近一分钟代理流量"><path d="M0 12H720 M0 48H720 M0 86H720" stroke="#ffffff28" stroke-dasharray="3 4"/>${['#47e8c3','#9bbaff'].map((c,j)=>`<polyline fill="none" stroke="${c}" stroke-width="2.5" vector-effect="non-scaling-stroke" points="${points.map((x,i)=>`${720-24*(points.length-1-i)},${86-80*x[j]/peak}`).join(' ')}"/>`).join('')}</svg>`
}
function overview(){
 const [d,u]=points.at(-1)||[0,0],n=s.nodes.filter(x=>x.ms>0).length
 return `<div class="hero"><div class="bar"><b>代理流量　·　最近 60 秒</b>${sync()}</div><h1>↓ ${bytes(d)}/s　<span style="color:#b5cbff;font-size:68%">↑ ${bytes(u)}/s</span></h1>${chart()}<div class="bar sub"><span>本次下载 ${bytes(s.down)}　上传 ${bytes(s.up)}</span><span>运行 ${Math.floor(s.uptime/3600)} 小时 ${Math.floor(s.uptime/60)%60} 分钟</span></div></div>
 <div class="stats">${metric('可选节点',s.nodes.length)}${metric('策略组',s.groups.length)}${metric('活跃连接',s.connections)}${metric('Go 堆内存',bytes(s.heap))}</div>
 <div class="grid"><article><div class="bar"><h3>配置状态</h3><span class="pill">${modes[s.mode]||'未配置'}</span></div>${row('当前状态',s.status)}${row('配置时间',time(s.active))}${row('上次成功检查',time(s.checked))}${row('自动更新',s.mode==='local'?'关闭':s.minutes+' 分钟')}${s.quota?row('套餐',quota()):''}</article><article><div class="bar"><h3>分流策略</h3>${btn('go','查看全部',1)}</div>${s.groups.filter(g=>g.kind==='selector').slice(0,4).map(g=>row(g.name,g.selected)).join('')}${row('出口测速通过',n+' / '+s.nodes.filter(x=>x.ms).length)}</article></div>`
}
function quota(){let q={};for(let a of s.quota.split(';')){let [k,v]=a.trim().split('=');q[k]=Number(v)}return(q.total?bytes(Math.max(0,q.total-(q.upload||0)-(q.download||0)))+' 剩余 ':'')+(q.expire?time(q.expire)+' 到期':'')}
function groups(){
 return `<div class="bar"><h2>策略组</h2>${btn('pool','＋ 新建分组','','primary')}</div><p>手动选择对新连接生效。自建组保留原始成员，缺失节点暂时跳过。无可用成员时停用该组，指向失效目标的自定义域名暂时拒绝，回切后自动恢复。</p>
 ${(s.pools||[]).filter(x=>!s.groups.some(g=>g.name===x.Name)).map(x=>row(x.Name,'已保留 · 暂无可用成员')).join('')}
 ${(s.rules||[]).filter(x=>!['DIRECT','REJECT'].includes(x.Target)&&!s.groups.some(g=>g.name===x.Target)).map(x=>row(x.Domain,'暂时拒绝 · '+x.Target)).join('')}
 <article><h3>智能优选</h3><p>仅使用手选组内直接列出的代理节点，跳过直连及嵌套组。开启后通过节点轮询 HTTPS 204，连续失败两次才隔离，两次成功恢复。改善至少 100 ms 且达到 20% 才择优，冷却 10 分钟。手选会自动退出托管。</p></article>
 <div class="grid">${s.groups.map((g,i)=>`<article><h3>${esc(g.name)}</h3><p>${g.kind==='selector'?'手动选择':'自动优选'} · ${g.members.length} 个候选</p>${g.kind==='selector'?`<div class="row"><select class="grow" aria-label="选择出口" id="sel${i}">${options(g.members,g.selected)}</select>${btn('select','应用',i,'primary')}</div>`:`<b>${esc(g.selected||'等待测速')}</b><details><summary>查看候选</summary>${g.members.map(x=>`<div>${esc(x)}</div>`).join('')}</details>`}${g.guard||g.eligible?btn('guard',g.guard?(g.eligible?'关闭优选并恢复原选择':'已暂停 · 关闭优选'):'开启智能优选',i):''}${(s.pools||[]).some(x=>x.Name===g.name)?btn('deletePool','移除分组',i):''}</article>`).join('')}</div>`
}
function pool(){return `<article><h2>新建分组</h2><input id="pname" placeholder="分组名称" maxlength="32"><label><input id="auto" type="checkbox" checked> 自动优选</label><div class="members">${s.nodes.map((n,i)=>`<label><input type="checkbox" value="${i}"> ${esc(n.name)}</label>`).join('')}</div><div class="row">${btn('savePool','保存分组','','primary')}${btn('go','取消',1)}</div></article>`}
function table(head,body){return `<div class="panel scroll"><table><thead><tr>${head.map(x=>`<th>${x}</th>`).join('')}</tr></thead><tbody>${body||`<tr><td colspan="${head.length}">暂无记录</td></tr>`}</tbody></table></div>`}
function nodes(){
 const a=s.nodes.map((n,i)=>({...n,i})).filter(n=>n.name.toLowerCase().includes(filter.toLowerCase()))
 if(order)a.sort((a,b)=>(a.ms>0?a.ms:1e8)-(b.ms>0?b.ms:1e8))
 return table(['节点','协议','健康状态','平滑延迟 / 波动','HTTPS 204','操作'],a.map(n=>`<tr><td>${esc(n.name)}</td><td>${esc(n.kind)}</td><td>${esc(n.health)}<br><small>${esc(time(n.quality.At))} · 连败 ${n.quality.Bad}</small></td><td>${n.quality.Delay?n.quality.Delay+' / '+n.quality.Jitter+' ms':'—'}</td><td><span class="pill ${n.ms<0?'bad':''}">${n.ms>0?n.ms+' ms':n.ms<0?'失败':'未测'}</span></td><td>${btn('probe','测速',n.i)}</td></tr>`).join(''))
}
function source(){
 return `<h2>${s.online?'订阅管理':'欢迎使用 HomeSing'}</h2><p>每个在线来源独立更新。备用源在运行目录中校验，不改变当前出口。切换会重载核心，保留手工规则和自建组。仅在可信网络操作。</p>
 <div class="grid">${s.feeds.map((f,i)=>`<article><div class="bar"><span class="pill ${f.failed?'bad':''}">${f.failed?(f.active?'使用中 · 更新失败':'更新失败'):f.active?'● 使用中':'备用'}</span><small>${esc(modes[f.mode])} · 每 ${f.minutes} 分钟</small></div>
 <h3>${esc(f.name)}</h3><small>最近检查　${esc(time(f.checked))}<br>预计下次　${f.next>Date.now()/1000?esc(time(f.next)):"等待调度"}</small>
 <details><summary>名称与更新周期</summary><label>显示名称<input id="label${i}" maxlength="32" value="${esc(f.name)}"></label><label>间隔 · 分钟<input id="period${i}" type="number" min="15" max="1440" value="${f.minutes}"></label>${btn('editFeed','保存设置',i)}</details>
 <div class="row">${f.active?sync():btn('switchFeed','切换使用',i,'primary')+btn('refreshFeed','立即更新',i)+btn('removeFeed','移除',i)}</div></article>`).join('')}</div>
 <h3>添加来源</h3><p>本地文件仅作为当前配置，不进入在线订阅库。切换前请保留本地原文件。</p>
 <article><div class="row">${Object.keys(modes).map(k=>btn('mode',modes[k],k,mode===k?'primary':'')).join('')}</div>
 ${mode==='local'?'':'<label>显示名称<input id="feedLabel" maxlength="32" placeholder="例如，备用线路 · 不要填写链接"></label>'}
 ${mode==='gist'?`<label>导入私有 source.json<input type="file" id="sourceFile" accept=".json"></label><p>或填写 Gist 原始目录与 Ed25519 验签公钥。只接受可信发布者生成的 HomeSing 签名包。</p><label>原始目录<input type="password" id="root" autocomplete="off" placeholder="https://gist.githubusercontent.com/…/raw/"></label><label>验签公钥<input id="key" placeholder="Base64 公钥"></label>`:mode==='url'?`<label>订阅链接<input type="password" id="url" autocomplete="off" placeholder="HTTPS · 不跟随重定向"></label>`:`<label>选择节点文件<input type="file" id="rawFile"></label><textarea id="raw" placeholder="粘贴 Clash YAML、sing-box JSON 或节点分享链接"></textarea>`}
 ${mode!=='gist'?'<p>仅导入兼容节点，自动去重并创建策略组。基础国内后缀直连，其余代理。不会执行订阅的脚本或监听配置。</p>':'<p>签名配置可定义核心行为，切勿导入来源不明的公钥。</p>'}
 ${mode!=='local'?`<label>更新周期（分钟）<input type="number" id="minutes" min="15" max="1440" value="${s.minutes||30}"></label>`:''}
 <div class="row">${btn('import','校验并应用','','primary')}${s.online&&mode!=='local'?btn('addFeed','仅存为备用'):''}${s.rollback?btn('rollback','恢复上一版'):''}</div></article>`
}
function rules(){
 return `<div class="bar"><h2>分流规则</h2>${btn('add','＋ 添加规则')}</div><p>按顺序匹配域名后缀，优先于基础规则，节点解析保留直连。已载入 ${s.dns} 条基础 DNS 规则和 ${s.routes} 条路由规则。</p>
 <article>${draft.map((r,i)=>`<div class="row list"><input class="grow" id="domain${i}" placeholder="example.org" value="${esc(r.Domain)}"><select class="grow" id="target${i}">${options([...new Set(['DIRECT','REJECT',...s.groups.map(g=>g.name),r.Target])],r.Target)}</select>${i?btn('up','上移',i):''}${btn('remove','删除',i)}</div>`).join('')||'<p>当前使用基础配置，没有本地覆盖。</p>'}<div class="row">${btn('save','保存并应用','','primary')}${btn('export','导出覆盖规则')}</div>
 <details><summary>高级 · 规则 JSON</summary><textarea id="json">${esc(JSON.stringify(draft,null,2))}</textarea>${btn('parse','载入编辑器')}</details></article><div class="panel"><h3>基础规则集</h3><div class="row">${(s.sets||[]).map(o=>`<span class="pill">${esc(o.Tag)}</span>`).join('')||'当前使用内置后缀列表'}</div></div>`
}
function readRules(){return draft.map((r,i)=>({Domain:$('domain'+i).value.trim().toLowerCase(),Target:$('target'+i).value}))}
function render(){
 $('nav').innerHTML=tabs.map((x,i)=>btn('go',x,i,tab===i?'active':'')).join('')
 $('view').innerHTML=[
 overview,groups,()=>`<div class="bar"><h2>出口测速</h2>${btn('probe',s.busy?'测速中…':'全部测速','all','primary')}</div><p>经每条代理发起 HTTPS 请求，包含握手时间。最多并发 3 条，会消耗少量套餐流量。</p><div class="row"><input class="grow" id="filter" value="${esc(filter)}" placeholder="搜索节点">${btn('sort',order?'恢复顺序':'延迟排序')}</div><div id="nodes">${nodes()}</div>`,
 source,rules,()=>`<h2>实时连接</h2><p>仅显示本插件处理中的 TCP 连接，最多 80 条。累计 ${s.total} 条。</p>`+table(['设备','目标','策略','下载','上传'],s.live.map(f=>`<tr><td>${esc(f.src)}</td><td>${esc(f.host)}</td><td>${esc(f.via)}</td><td>${bytes(f.down)}</td><td>${bytes(f.up)}</td></tr>`).join('')),
 ()=>`<h2>运行记录</h2><p>最近 24 条管理事件 · UTC · 仅内存保存</p><article>${(s.history||[]).map(x=>`<div class="list">${esc(x)}</div>`).join('')}</article>`
 ,dnsPage][tab]()
}
async function poll(full=false){
 const x=await request('status'),t=Date.now()
 if(prev&&t-prev.t>800){points.push([Math.max(0,(x.down-prev.d)*1000/(t-prev.t)),Math.max(0,(x.up-prev.u)*1000/(t-prev.t))]);points=points.slice(-31)}
 prev={t,d:x.down,u:x.up}
 if(!s){tab=x.online?0:3;mode=x.mode||'gist';full=true}
 s=x;$('badge').textContent=s.online?'●  核心运行中':'等待导入';$('badge').className='pill'+(s.online?'':' bad')
 if(tab===7&&!full&&!pending){await refreshDNS();return}
 if(full){draft=s.rules||[];render()}else if([0,5,6].includes(tab))render();else if(tab===2&&$('nodes')){$('nodes').innerHTML=nodes();document.querySelector('[data-i="all"]').textContent=s.busy?'测速中…':'全部测速'}
}
document.addEventListener('input',e=>{if(e.target.id==='filter'){filter=e.target.value;$('nodes').innerHTML=nodes()}})
document.addEventListener('click',async e=>{
 let b=e.target.closest('button');if(!b||pending)return
 const a=b.dataset.act,k=b.dataset.i,i=Number(k);let cmd=a,v={}
 try{
 if(a==='go'){if(i===7)dnsState=await request('filterStatus');tab=i;draft=s.rules||[];render();return}
 if(tab===7){pending=true;b.disabled=true;await dnsAction(a);return}
 if(a==='mode'){mode=k;render();return}
 if(a==='pool'){$('view').innerHTML=pool();return}
 if(a==='sort'){order=!order;render();return}
 if(a==='probe')v.Name=k==='all'?'':s.nodes[i].name
 if(a==='guard'){
 const g=s.groups[i]
 if(!g.guard&&!confirm('允许该组自动测速并改用组内代理节点？可能替换当前直连或地区策略，会消耗少量流量。'))return
 v={Name:g.name,Member:g.guard?'off':'on',ID:s.scope}
 }
 if(a==='select')v={ID:s.scope,Name:s.groups[i].name,Member:$('sel'+i).value}
 if(['switchFeed','editFeed','removeFeed','refreshFeed'].includes(a)){
 const f=s.feeds[i];v={ID:f.id}
 if(a==='editFeed'){v.Label=$('label'+i).value.trim();v.Minutes=Number($('period'+i).value)}
 if((a==='switchFeed'||a==='removeFeed')&&b.dataset.confirm!==f.id){
 b.dataset.confirm=f.id;const old=b.textContent;b.textContent=a==='switchFeed'?'确认切换并重载':'确认移除';setTimeout(()=>{delete b.dataset.confirm;b.textContent=old},6000);return
 }
 }
 if(a==='import'||a==='addFeed'){
 v={Mode:mode,Label:$('feedLabel')?.value.trim()||'',Minutes:Number($('minutes')?.value||30)}
 if(mode==='gist'){let f=$('sourceFile').files[0];let src=f?JSON.parse(await f.text()):{Root:$('root').value.trim(),Key:$('key').value.trim()};v.Source={Root:src.Root,Key:src.Key}}
 if(mode==='url')v.URL=$('url').value.trim()
 if(mode==='local'){let f=$('rawFile').files[0];v.Raw=f?await f.text():$('raw').value}
 }
 if(tab===4){draft=readRules()
 if(a==='parse'){let x=JSON.parse($('json').value);if(!Array.isArray(x)||x.length>256||!x.every(r=>typeof r.Domain==='string'&&typeof r.Target==='string'))throw Error('规则格式不正确');draft=x}
 if(a==='add')draft.push({Domain:'',Target:'DIRECT'})
 if(a==='up')[draft[i-1],draft[i]]=[draft[i],draft[i-1]]
 if(a==='remove')draft.splice(i,1)
 if(a==='export'){let link=document.createElement('a');link.href=URL.createObjectURL(new Blob([JSON.stringify(draft,null,2)]));link.download='rules.json';link.click();URL.revokeObjectURL(link.href);return}
 if(a!=='save'){render();return}}
 if(['save','savePool','deletePool'].includes(a)){
 cmd='edit';v={Rules:tab===4?draft:s.rules,Groups:[...(s.pools||[])]}
 if(a==='savePool')v.Groups.push({Name:$('pname').value.trim(),Auto:$('auto').checked,Nodes:[...document.querySelectorAll('.members input:checked')].map(x=>s.nodes[x.value].name)})
 if(a==='deletePool')v.Groups=v.Groups.filter(g=>g.Name!==s.groups[i].name)
 }
 pending=true;b.disabled=true;msg('正在处理…');await request(cmd,v)
 if(cmd==='import'||cmd==='rollback')tab=0
 await poll(true);msg(cmd==='probe'?'已开始测试':'操作完成')
 }catch(err){msg(err instanceof SyntaxError?'配置格式不正确':err.message)}finally{pending=false;b.disabled=false}
})
let dnsState
function dnsPage(){
 const f=dnsState,c=f.config
 return `<div class="bar"><h2>DNS 与广告过滤</h2><a href="/adblock" target="_blank" rel="noopener noreferrer">打开 ZTEPlus 原生过滤 ↗</a></div>
 <p>宿主优先处理本地域名和广告过滤，随后 HomeSing 对接收到的查询进行分流。这里不会修改宿主或签名配置。</p>
 <div id="dnsStats">${dnsStats(f)}</div>
 <article><div class="bar"><h3>域名检测</h3><small>使用已生效的规则</small></div><div class="row"><input id="checkDomain" aria-label="测试域名" class="grow" placeholder="ad.doubleclick.net" maxlength="253">${btn('filterTest','检测')}</div>
 <div id="verdict" role="status"></div><small>会向宿主发起 A 查询。NXDOMAIN 也可能表示域名不存在。设备范围和缓存可能影响实际结果。</small></article>
 <div class="panel"><h3>过滤方式</h3>
 <div class="grid">${['复用 ZTEPlus 原生过滤','HomeSing 独立过滤'].map((v,i)=>`<label class="choice"><input type="radio" name="dnsMode" id="fm${i}" ${!!i===c.Independent?'checked':''}> <b>${v}</b><p>${i?'自行维护订阅和黑白名单。可与宿主叠加，也可在宿主关闭广告过滤时单独使用。':'默认推荐。插件不加载广告库，订阅、例外和全屋拦截统计在宿主中管理。'}</p></label>`).join('')}</div>
 <div id="independent" ${c.Independent?'':'hidden'}>
 <label class="choice"><input type="checkbox" id="inspect" ${c.Inspect?'checked':''}> <b>连接阶段二次过滤</b><p>检查已接管 TCP 443 的 TLS SNI 和 80 的 HTTP Host，按独立规则拦截。只查看握手域名，不解密流量。直连 IP、UDP、加密客户端握手不保证覆盖。</p></label>
 <h3>规则订阅</h3><p>可只使用手动名单。预设直连失败会通过第一个手动策略组重试，可能消耗套餐流量。自定义源仅直连。更新失败保留原设置。</p>
 <div class="grid"><div>
 <label><input type="checkbox" id="anti" ${c.Anti?'checked':''}> Anti-AD　<small>privacy-protection-tools</small></label>
 <label><input type="checkbox" id="black" ${c.Black?'checked':''}> AdBlackDomain　<small>blackmatrix7</small></label></div>
 <label>自动更新间隔（小时）<select id="hours">${options(['6','12','24','72'],String(c.Hours))}</select></label></div>
 <label>自定义 HTTPS 订阅<input type="password" id="custom" autocomplete="off" placeholder="${f.custom?'已保存 · 留空不变':'https://…'}"></label>
 ${f.custom?'<label><input type="checkbox" id="forget"> 移除已保存的自定义地址</label>':''}
 <small>支持纯域名、Hosts、Clash 域名列表和简单的 ||域名^ 语法。仅限可信公网源，单份小于 14 MiB，总计最多 55 万条。</small>
 <div class="grid">${[['allow','白名单',c.Allow],['deny','黑名单',c.Deny]].map(([id,label,v])=>`<label>${label}<textarea id="${id}" placeholder="每行一个域名，包含子域名" spellcheck="false">${esc((v||[]).join('\n'))}</textarea></label>`).join('')}</div>
 <p>独立过滤优先级为白名单、黑名单、订阅。白名单无法撤销宿主拦截或分流规则中的 REJECT。</p></div>
 <div class="row">${btn('filterApply','保存并应用','','primary')}${btn('filterCancel','还原表单')}<small>切回原生会释放订阅索引，保留表单设置。</small></div></div>
 <label>筛选最近连接拦截<input id="eventFilter" placeholder="输入设备 IP、域名、协议或规则关键词" maxlength="253"></label>
 <div id="dnsTop">${dnsTop(f)}</div>`
}
function dnsStats(f){
 const running=f.config.Independent
 return `<div class="stats">${metric('生效模式',running?'独立':'原生')}${metric('到达插件的查询',f.seen.toLocaleString())}${metric('独立拦截',f.blocked.toLocaleString())}${metric('独立订阅规则',f.rules.toLocaleString())}</div>
 <div class="panel"><div class="bar"><b>独立规则更新</b><span class="pill ${/失败|异常/.test(f.message)?'bad':''}">${esc(f.message||(running?'已载入':'未启用'))}</span>${running&&f.rules?btn('filterRefresh','立即更新'):''}</div>
 ${running&&f.rules?row('上次成功 · 每 '+f.config.Hours+' 小时',time(f.updated))+row('去重前 · Anti-AD / AdBlackDomain / 自定义',f.counts.join(' / ')):''}${f.attempt?row('最近操作',time(f.attempt)):''}</div>`
}
document.addEventListener('input',e=>{if(e.target.id==='eventFilter'&&dnsState)$('dnsTop').innerHTML=dnsTop(dnsState)})
function dnsTop(f){
 const query=($('eventFilter')?.value||'').trim().toLowerCase()
 const events=(f.events||[]).filter(x=>[x.Peer,x.Host,x.Kind,x.Reason].some(v=>String(v).toLowerCase().includes(query)))
 return `<article><h3>广告过滤诊断</h3>
 <div class="stats">${metric('独立 DNS 拦截',f.dnsDenied)}${metric('连接拦截',f.denied)}${metric('TLS 已识别',f.diag.TLS)}${metric('HTTP 已识别',f.diag.HTTP)}</div>
 ${row('握手超时 / 未识别',f.diag.Timeout+' / '+f.diag.Unknown)}${row('并发已满 / 其他端口',f.diag.Busy+' / '+f.diag.OtherPort)}
 <p>只统计到达插件的请求。以上四类继续原分流。若复测时计数不变，请检查设备 DNS、直连 IP、IPv6 或 QUIC。原生提前拦截也不会计入。</p></article>
 <article><div class="bar"><h3>连接拦截记录</h3><span class="pill">${f.config.Inspect&&f.config.Independent?'开启':'关闭'}</span></div><p>识别 ${f.inspected} 次 · 拦截 ${f.denied} 次。最近 32 条仅保留在内存，不上报设备和域名。</p>${events.map(x=>row(x.Host,x.Kind+' · '+x.Peer+' · '+time(x.At)+' · '+x.Reason)).join('')||'<small>暂无匹配的连接拦截</small>'}</article><article><div class="bar"><h3>独立拦截排行</h3>${btn('filterReset','清零统计')}</div><p>仅在内存保留最近 512 次独立拦截，显示前 8 位。查询总数和拦截总数从启动或清零开始累计。</p>${(f.top||[]).map(x=>row(x.Name,x.Hits+' 次')).join('')||'<small>尚无独立拦截记录</small>'}</article>`
}
async function dnsAction(a){
 if(a==='filterTest'){
 const name=$('checkDomain').value.trim()||'ad.doubleclick.net'
 const r=await request(a,{Name:name})
 $('verdict').innerHTML=row(name,r.host)+row(r.hit?'独立拦截':'独立放行',r.reason);return
 }
 if(a==='filterCancel'){render();return}
 if(a==='filterApply'){
 const checked=id=>!!$(id)?.checked,lines=id=>$(id).value.split('\n').map(x=>x.trim()).filter(Boolean)
 await request(a,{Filter:{Inspect:checked('inspect'),Independent:checked('fm1'),Anti:checked('anti'),Black:checked('black'),Custom:$('custom').value.trim(),Forget:checked('forget'),Hours:Number($('hours').value),Allow:lines('allow'),Deny:lines('deny')}})
 }else await request(a)
 if(a!=='filterReset'){
 msg('正在校验规则，成功后自动生效')
 for(;;){
 dnsState=await request('filterStatus')
 $('dnsStats').innerHTML=dnsStats(dnsState)
 if(dnsState.message!=='更新中')break
 await new Promise(resolve=>setTimeout(resolve,1400))
 }
 msg(dnsState.message)
 if(dnsState.message==='已应用'&&a==='filterApply')render()
 }
 await refreshDNS()
}
async function refreshDNS(){
 const f=await request('filterStatus')
 if(tab!==7||!$('dnsStats'))return
 dnsState=f;$('dnsStats').innerHTML=dnsStats(f);$('dnsTop').innerHTML=dnsTop(f)
}
document.addEventListener('change',e=>{if(e.target.name==='dnsMode')$('independent').hidden=!$('fm1').checked})


async function tick(){try{if(!pending&&!document.hidden)await poll()}catch(e){$('badge').textContent='暂时离线';msg(e.message)}finally{setTimeout(tick,2000)}}
tick()

