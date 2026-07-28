(function(){
  if(typeof buildTree!=='function') return;
  var _origBT=buildTree;
  window.buildTree=function(p){
    var wrap=document.getElementById('dtree');
    if(!wrap){return _origBT(p);}
    wrap.innerHTML='';
    var layers=p.layers||[];
    layers.forEach(function(layer){
      var div=document.createElement('div');div.className='wl';
      var band=document.createElement('div');band.className='wl-band';
      var lc=layer.color||'#94a3b8';
      band.style.setProperty('--band-color',lc);
      var open={v:true};
      var hdr=document.createElement('div');hdr.className='wl-hdr';
      hdr.style.color=lc;
      hdr.innerHTML='<span class="arr">▾</span><span class="wl-title" style="color:'+lc+'">'+esc(layer.title)+'</span>';
      var fields=document.createElement('div');fields.className='wl-fields';
      (layer.fields||[]).forEach(function(f){
        var row=document.createElement('div');row.className='wf';
        var hasSub=f.sub&&f.sub.length;
        if(hasSub) row.classList.add('wf-toggle');
        row.innerHTML='<span class="wfn">'+esc(f.n)+'</span><span class="wfv">'+esc(f.v)+'</span>'+(f.note?'<span class="wfnote">// '+esc(f.note)+'</span>':'');
        fields.appendChild(row);
        if(hasSub){
          var subDiv=document.createElement('div');subDiv.className='wf-sub';subDiv.style.display='none';
          f.sub.forEach(function(sf){
            var sr=document.createElement('div');sr.className='wf';
            sr.innerHTML='<span class="wfn">'+esc(sf.n)+'</span><span class="wfv">'+esc(sf.v)+'</span>';
            subDiv.appendChild(sr);
          });
          fields.appendChild(subDiv);
          row.addEventListener('click',function(){
            var showing=subDiv.style.display!=='none';
            subDiv.style.display=showing?'none':'';
            row.classList.toggle('open',!showing);
          });
        }
      });
      hdr.onclick=function(){open.v=!open.v;fields.style.display=open.v?'':'none';hdr.querySelector('.arr').textContent=open.v?'▾':'▸';};
      band.appendChild(hdr);band.appendChild(fields);
      div.appendChild(band);wrap.appendChild(div);
    });
  };
  function esc(s){s=String(s==null?'':s);return s.replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
})();

(function(){
  function activateTreeTab(){
    var dtabs=document.getElementById('dtabs');
    if(!dtabs) return false;
    var tabs=dtabs.querySelectorAll('.ptab,.pcap-tab,[class*="tab-btn"]');
    if(!tabs.length) return false;
    var treeTab=null;
    for(var i=0;i<tabs.length;i++){
      var t=tabs[i];
      var txt=(t.textContent||'').toLowerCase();
      var tgt=(t.getAttribute('data-target')||t.getAttribute('data-pane')||t.getAttribute('href')||'').toLowerCase();
      if(txt.indexOf('tree')>=0||txt.indexOf('decode')>=0||txt.indexOf('layer')>=0||txt.indexOf('protocol')>=0||tgt.indexOf('dtree')>=0||tgt.indexOf('tree')>=0){
        treeTab=t; break;
      }
    }
    if(!treeTab){
      var dtree=document.getElementById('dtree');
      if(dtree){
        var pane=dtree.closest('.ptab-pane,.pcap-tab-pane,.tab-pane,[class*="tab-pane"]');
        if(pane){
          var paneId=pane.id||pane.getAttribute('data-id');
          if(paneId){
            for(var i=0;i<tabs.length;i++){
              var tgt2=(tabs[i].getAttribute('data-target')||tabs[i].getAttribute('data-pane')||tabs[i].getAttribute('href')||'');
              if(tgt2.replace('#','')==paneId){treeTab=tabs[i];break;}
            }
          }
          if(!treeTab){
            var allPanes=pane.parentElement?pane.parentElement.querySelectorAll('.ptab-pane,.pcap-tab-pane,.tab-pane,[class*="tab-pane"]'):[];
            for(var i=0;i<allPanes.length;i++){
              if(allPanes[i]===pane&&tabs[i]){treeTab=tabs[i];break;}
            }
          }
        }
      }
    }
    if(treeTab){
      treeTab.click();
      return true;
    }
    return false;
  }
  var dpane=document.getElementById('dpane');
  if(dpane){
    new MutationObserver(function(){
      setTimeout(activateTreeTab,50);
    }).observe(dpane,{childList:true,subtree:true});
  }else{
    document.addEventListener('DOMContentLoaded',function(){
      var dp=document.getElementById('dpane');
      if(dp){
        new MutationObserver(function(){
          setTimeout(activateTreeTab,50);
        }).observe(dp,{childList:true,subtree:true});
      }
    });
  }
})();
