(function(){
  var PAL=['#00d4ff','#f59e0b','#34d399','#ec4899','#a78bfa','#ff6b6b','#fbbf24','#22d3ee','#4ade80','#f472b6','#60a5fa','#fb923c'];
  function colorFor(proto){
    if(typeof pc==='function'){ try{ return pc(proto); }catch(e){} }
    var hh=0; for(var i=0;i<proto.length;i++) hh=(hh*31+proto.charCodeAt(i))>>>0;
    return PAL[hh%PAL.length];
  }
  function esc(s){ s=String(s==null?'':s); return s.replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];}); }
  function fmtRate(bps){ if(bps>=1e6)return (bps/1e6).toFixed(1)+' MB/s'; if(bps>=1e3)return (bps/1e3).toFixed(1)+' KB/s'; return Math.round(bps)+' B/s'; }
  function fmtT(s){ if(s>=60)return (s/60).toFixed(1)+'m'; if(s>=1)return s.toFixed(1)+'s'; return Math.round(s*1000)+'ms'; }
  function cssVar(n,fb){ try{ var v=getComputedStyle(document.documentElement).getPropertyValue(n).trim(); return v||fb; }catch(e){ return fb; } }
  function onTheme(fn){ var b=document.getElementById('theme-btn'); if(b) b.addEventListener('click',function(){ setTimeout(fn,40); }); }
  function addThroughput(){
    if(typeof TL_DATA==='undefined' || !TL_DATA || !TL_DATA.length) return;
    var tl=document.getElementById('tl-cv'); if(!tl) return;
    if(document.getElementById('tp-cv')) return;
    var cvWrap=tl.parentElement, pad=cvWrap.parentElement; if(!pad) return;
    var box=document.createElement('div');
    box.innerHTML='<div class="sm muted" style="margin:0 0 4px;font-weight:700">Throughput over time - stacked by protocol</div>'
      +'<div style="height:96px;position:relative"><canvas id="tp-cv"></canvas></div>'
      +'<div id="tp-legend" style="display:flex;flex-wrap:wrap;gap:10px;margin:5px 0 12px;font:600 10px var(--mono);color:var(--muted)"></div>';
    pad.insertBefore(box, cvWrap);
    var canvas=document.getElementById('tp-cv');
    var xs=TL_DATA.map(function(p){return p.x;});
    var minX=Math.min.apply(null,xs), maxX=Math.max.apply(null,xs);
    if(!(maxX>minX)) maxX=minX+1;
    var NB=Math.max(20, Math.min(120, Math.floor((pad.clientWidth||600)/8)));
    var binW=(maxX-minX)/NB;
    var protos=[], seen={};
    TL_DATA.forEach(function(p){ if(!seen[p.proto]){ seen[p.proto]=1; protos.push(p.proto); } });
    var bins=[]; for(var i=0;i<NB;i++) bins.push({});
    TL_DATA.forEach(function(p){
      var bi=Math.min(NB-1, Math.max(0, Math.floor((p.x-minX)/binW)));
      bins[bi][p.proto]=(bins[bi][p.proto]||0)+(p.y||0);
    });
    var maxTotal=1;
    bins.forEach(function(b){ var s=0; for(var k in b) s+=b[k]; if(s>maxTotal) maxTotal=s; });
    document.getElementById('tp-legend').innerHTML=protos.map(function(p){
      return '<span style="display:inline-flex;align-items:center;gap:4px"><span style="width:9px;height:9px;border-radius:2px;background:'+colorFor(p)+'"></span>'+esc(p)+'</span>';
    }).join('');
    function draw(){
      var W=canvas.width=canvas.parentElement.clientWidth||600;
      var H=canvas.height=canvas.parentElement.clientHeight||96;
      var ctx=canvas.getContext('2d'); ctx.clearRect(0,0,W,H);
      var PADL=52,PADB=14,PADT=6,PADR=8, plotW=W-PADL-PADR, plotH=H-PADT-PADB;
      var lt=document.body.classList.contains('light'), axc=lt?'rgba(71,85,105,.8)':'rgba(148,170,200,.7)';
      ctx.fillStyle=axc; ctx.font='9px monospace'; ctx.textAlign='right';
      ctx.fillText(fmtRate(maxTotal/(binW||1)), PADL-5, PADT+8);
      ctx.fillText('0', PADL-5, PADT+plotH);
      ctx.strokeStyle=lt?'rgba(71,85,105,.15)':'rgba(148,170,200,.12)';
      ctx.beginPath(); ctx.moveTo(PADL,PADT+plotH); ctx.lineTo(W-PADR,PADT+plotH); ctx.stroke();
      var bw=plotW/NB;
      for(var i=0;i<NB;i++){
        var x=PADL+i*bw, yacc=PADT+plotH;
        for(var pi=0;pi<protos.length;pi++){
          var v=bins[i][protos[pi]]||0; if(!v) continue;
          var hh=v/maxTotal*plotH; ctx.fillStyle=colorFor(protos[pi]);
          ctx.fillRect(x, yacc-hh, Math.max(1,bw-0.5), hh); yacc-=hh;
        }
      }
      ctx.fillStyle=axc;
      ctx.textAlign='left';   ctx.fillText(fmtT(0), PADL, H-3);
      ctx.textAlign='center'; ctx.fillText(fmtT((maxX-minX)/2), PADL+plotW/2, H-3);
      ctx.textAlign='right';  ctx.fillText(fmtT(maxX-minX), W-PADR, H-3);
    }
    draw();
    var to; window.addEventListener('resize',function(){ clearTimeout(to); to=setTimeout(draw,150); });
    onTheme(draw);
  }
  function fieldOf(layers,name){
    if(!layers) return '';
    for(var i=0;i<layers.length;i++){ var fs=layers[i].fields||[];
      for(var j=0;j<fs.length;j++){ if(fs[j].n===name) return fs[j].v; } }
    return '';
  }
  function buildEdpTopology(){
    if(typeof ALL_PKTS==='undefined' || !ALL_PKTS) return;
    if(document.getElementById('edp-topo-card')) return;
    var pkts=Array.isArray(ALL_PKTS)?ALL_PKTS:Object.values(ALL_PKTS), devs={};
    for(var i=0;i<pkts.length;i++){
      var p=pkts[i]||{}; if((p.proto||'')!=='EDP') continue;
      var name=fieldOf(p.layers,'Device Name');
      var mac =fieldOf(p.layers,'Machine MAC') || p.src_mac || '';
      var ver =fieldOf(p.layers,'EXOS Version');
      var sp  =fieldOf(p.layers,'Slot / Port');
      if(!name && p.summary){ var mm=/[[]([^\]]+)[]]/.exec(p.summary); if(mm) name=mm[1]; }
      var key=mac||name||('edp'+i);
      if(!devs[key]) devs[key]={name:name||'(unknown)', mac:mac, ver:ver, ports:{}};
      if(ver && !devs[key].ver) devs[key].ver=ver;
      if(sp) devs[key].ports[sp]=1;
    }
    var list=Object.keys(devs).map(function(k){ var d=devs[k]; d.portList=Object.keys(d.ports); return d; });
    if(!list.length) return;
    var tlCanvas=document.getElementById('tl-cv');
    var afterCard=tlCanvas?tlCanvas.closest('.card'):null;
    var card=document.createElement('div'); card.className='card'; card.id='edp-topo-card';
    card.innerHTML='<div class="ch">Network Topology - L2 Discovery (EDP) <span class="cnt">'+list.length+(list.length===1?' device':' devices')+'</span></div>'
      +'<div class="cb"><div style="height:'+Math.max(220,140+list.length*22)+'px;position:relative"><canvas id="edp-cv"></canvas></div>'
      +'<div id="edp-list" style="margin-top:8px;display:flex;flex-direction:column;gap:4px"></div>'
      +'<div class="sm muted" style="margin-top:6px">Discovered via Extreme Discovery Protocol (LLC/SNAP PID 0x00bb)</div></div>';
    if(afterCard && afterCard.parentElement) afterCard.parentElement.insertBefore(card, afterCard.nextSibling);
    else { var anyCard=document.querySelector('.card'); if(anyCard && anyCard.parentElement) anyCard.parentElement.appendChild(card); else return; }
    document.getElementById('edp-list').innerHTML=list.map(function(d){
      return '<div style="display:flex;align-items:baseline;gap:8px"><span style="color:var(--acc);font:600 12px var(--mono)">'+esc(d.name)+'</span>'
        +'<span class="muted sm">'+esc(d.mac)+(d.ver?(' - v'+esc(d.ver)):'')+(d.portList.length?(' - ports '+esc(d.portList.join(', '))):'')+'</span></div>';
    }).join('');
    var canvas=document.getElementById('edp-cv');
    function drawNode(ctx,x,y,label,col,center,txt){
      var r=center?9:7; ctx.beginPath(); ctx.arc(x,y,r,0,2*Math.PI);
      ctx.fillStyle=col; ctx.fill(); ctx.strokeStyle='rgba(255,255,255,.55)'; ctx.lineWidth=1; ctx.stroke();
      ctx.fillStyle=txt; ctx.font=(center?'bold ':'')+'10px Inter,sans-serif'; ctx.textAlign='center';
      var t=label.length>24?label.slice(0,23)+'...':label; ctx.fillText(t, x, y+r+13);
    }
    function draw(){
      var W=canvas.width=canvas.parentElement.clientWidth||600;
      var H=canvas.height=canvas.parentElement.clientHeight||240;
      var ctx=canvas.getContext('2d'); ctx.clearRect(0,0,W,H);
      var lt=document.body.classList.contains('light'), txt=lt?'#1e293b':'#cbd5e1';
      var ACC=cssVar('--acc','#7C3AED'), ACC2=cssVar('--acc2','#2563EB');
      var cx=W/2, cy=H/2, n=list.length, R=Math.max(60, Math.min(W,H)/2-58);
      var pos=list.map(function(d,i){ var a=(-Math.PI/2)+i*2*Math.PI/n;
        return { x:cx+(n===1?0:R)*Math.cos(a), y:cy+(n===1?-R:R)*Math.sin(a), d:d }; });
      pos.forEach(function(pp){
        ctx.save(); ctx.globalAlpha=0.4; ctx.strokeStyle=ACC; ctx.lineWidth=1.5;
        ctx.beginPath(); ctx.moveTo(cx,cy); ctx.lineTo(pp.x,pp.y); ctx.stroke(); ctx.restore();
        if(pp.d.portList.length){ ctx.fillStyle=lt?'rgba(71,85,105,.85)':'rgba(148,170,200,.85)';
          ctx.font='9px monospace'; ctx.textAlign='center';
          ctx.fillText(pp.d.portList.length+(pp.d.portList.length===1?' port':' ports'), (cx+pp.x)/2, (cy+pp.y)/2-3); }
      });
      pos.forEach(function(pp){ drawNode(ctx,pp.x,pp.y,pp.d.name,ACC2,false,txt); });
      drawNode(ctx,cx,cy,'Capture Point',ACC,true,txt);
    }
    draw();
    var to; window.addEventListener('resize',function(){ clearTimeout(to); to=setTimeout(draw,150); });
    onTheme(draw);
  }
  function vizInit(){ }
  if(document.readyState==='loading'){ document.addEventListener('DOMContentLoaded',vizInit); }
  else{ vizInit(); }
})();
