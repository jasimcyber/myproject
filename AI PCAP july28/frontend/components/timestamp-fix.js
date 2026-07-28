(function(){
 if(typeof ALL_PKTS==='undefined'||!ALL_PKTS.length)return;
 var t0=ALL_PKTS.reduce(function(m,p){return p.ts<m?p.ts:m},Infinity);
 function fmtRel(ts){return (ts-t0).toFixed(6)}
 function fmtWall(ts){var d=new Date(ts*1000);
  return d.getHours().toString().padStart(2,'0')+':'+
  d.getMinutes().toString().padStart(2,'0')+':'+d.getSeconds().toString().padStart(2,'0')+'.'+
  d.getMilliseconds().toString().padStart(3,'0')}
 var tsMap={};ALL_PKTS.forEach(function(p){tsMap[p.ts.toFixed(4)]=p.ts});
 function fixRows(){
  var rows=document.querySelectorAll('#ptb tr');
  rows.forEach(function(row){var td=row.querySelector('td');
   if(!td||td.dataset.tsfixed)return;
   var txt=td.textContent.trim(),ts=tsMap[txt];
   if(ts!==undefined){td.textContent=fmtRel(ts);td.title='Wall clock: '+fmtWall(ts);td.dataset.tsfixed='1'}})}
 var hdr=document.querySelector('#pt th[onclick*="ts"]');
 if(hdr){hdr.innerHTML='Time &#916;';hdr.title='Seconds since first packet (hover for wall-clock time)'}
 fixRows();
 var ptb=document.getElementById('ptb');
 if(ptb){new MutationObserver(function(){fixRows()}).observe(ptb,{childList:true})}
})();
