(function(){
  var MAP={
    '#0d1829':'#ffffff',
    '#0a1020':'#eef2f7',
    '#07101a':'#ffffff',
    '#070d1a':'#ffffff',
    '#1e3a5f':'#cbd5e1',
    '#e2e8f0':'#0f172a',
    '#4a6080':'#64748b',
    '#334155':'#94a3b8'
  };
  function mc(v){ if(typeof v!=='string') return v; var k=v.toLowerCase().trim(); return MAP[k]||v; }
  function patch(ctx){
    if(!ctx||ctx.__lt) return; ctx.__lt=true;
    var proto=(ctx.constructor&&ctx.constructor.prototype)||CanvasRenderingContext2D.prototype;
    ['fillStyle','strokeStyle'].forEach(function(p){
      var d=Object.getOwnPropertyDescriptor(proto,p);
      if(!d||!d.set) return;
      try{
        Object.defineProperty(ctx,p,{
          configurable:true,
          get:function(){ return d.get.call(ctx); },
          set:function(v){ d.set.call(ctx, mc(v)); }
        });
      }catch(e){}
    });
  }
  function apply(){
    var cv=document.getElementById('flow-cv'); if(!cv) return false;
    cv.style.background='#ffffff';
    var sc=document.getElementById('flow-scroll'); if(sc) sc.style.background='#ffffff';
    patch(cv.getContext('2d'));
    hidpi(cv);
    if(typeof window.buildFlowDiagram==='function'){ try{ window.buildFlowDiagram(); }catch(e){} }
    return true;
  }
  function hidpi(cv){
    if(!cv||cv.__hd) return; cv.__hd=true;
    var dpr=Math.max(1, window.devicePixelRatio||1);
    if(dpr===1) return;
    var proto=Object.getPrototypeOf(cv)||HTMLCanvasElement.prototype;
    var wd=Object.getOwnPropertyDescriptor(proto,'width');
    var hd=Object.getOwnPropertyDescriptor(proto,'height');
    if(!wd||!hd) return;
    try{
      Object.defineProperty(cv,'width',{
        configurable:true,
        get:function(){ return Math.round(wd.get.call(cv)/dpr); },
        set:function(v){ wd.set.call(cv, Math.round(v*dpr)); cv.style.width=v+'px'; }
      });
      Object.defineProperty(cv,'height',{
        configurable:true,
        get:function(){ return Math.round(hd.get.call(cv)/dpr); },
        set:function(v){ hd.set.call(cv, Math.round(v*dpr)); cv.style.height=v+'px';
          try{ cv.getContext('2d').setTransform(dpr,0,0,dpr,0,0); }catch(e){} }
      });
    }catch(e){}
  }
  function tryApply(n){ if(apply()) return; if(n>0) setTimeout(function(){ tryApply(n-1); },400); }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',function(){ tryApply(25); });
  else tryApply(25);
  document.addEventListener('click',function(){
    setTimeout(function(){
      var cv=document.getElementById('flow-cv'); if(!cv) return;
      var ctx=cv.getContext('2d');
      if(!ctx.__lt || !cv.__hd){ cv.style.background='#ffffff'; patch(ctx); hidpi(cv);
        if(typeof window.buildFlowDiagram==='function'){ try{ window.buildFlowDiagram(); }catch(e){} } }
    },200);
  });
})();
