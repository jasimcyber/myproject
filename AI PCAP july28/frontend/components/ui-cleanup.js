(function(){
  /* ─────────────────────────────────────────────────────────────
     Premium UX helpers — count-up, toast, value-flash, view-
     transition stagger. All non-destructive; append-only.
     ───────────────────────────────────────────────────────────── */

  // ── Count-up animation for KPI numbers ──────────────────────
  function countUpEl(el, duration) {
    var raw = el.textContent.replace(/,/g,'');
    var num = parseFloat(raw);
    if (isNaN(num) || num < 10) return;
    var start = 0, t0 = null;
    var suffix = raw.replace(/[\d.]/g,'');
    var isFloat = raw.indexOf('.') !== -1;
    function step(ts) {
      if (!t0) t0 = ts;
      var pct = Math.min((ts - t0) / duration, 1);
      // ease-out cubic
      var ease = 1 - Math.pow(1 - pct, 3);
      var cur = num * ease;
      el.textContent = (isFloat ? cur.toFixed(1) : Math.round(cur).toLocaleString()) + suffix;
      if (pct < 1) requestAnimationFrame(step);
      else el.textContent = (isFloat ? num.toFixed(1) : num.toLocaleString()) + suffix;
    }
    requestAnimationFrame(step);
  }

  // ── Global toast API ─────────────────────────────────────────
  window.showToast = function(msg, type, duration) {
    type = type || 'info'; duration = duration || 3500;
    var container = document.getElementById('toast-container');
    if (!container) {
      container = document.createElement('div');
      container.id = 'toast-container';
      document.body.appendChild(container);
    }
    var toast = document.createElement('div');
    toast.className = 'toast toast-' + type;
    toast.textContent = msg;
    container.appendChild(toast);
    setTimeout(function() {
      toast.classList.add('out');
      setTimeout(function() { toast.remove(); }, 320);
    }, duration);
  };

  // ── Value-flash helper (highlight when number updates) ───────
  window.flashValue = function(el) {
    if (!el) return;
    el.classList.remove('value-updated');
    void el.offsetWidth; // reflow to restart animation
    el.classList.add('value-updated');
  };

  // ── View-transition stagger: re-run entry animations ─────────
  function staggerCards(view) {
    if (!view) return;
    var cards = view.querySelectorAll('.card,.sc');
    cards.forEach(function(c, i) {
      c.style.animation = 'none';
      c.style.opacity = '0';
      (function(card, idx){
        setTimeout(function(){
          card.style.animation = '';
          card.style.opacity   = '';
          card.style.animationName      = 'stagger';
          card.style.animationDuration  = '380ms';
          card.style.animationDelay     = (idx * 55) + 'ms';
          card.style.animationFillMode  = 'both';
          card.style.animationTimingFunction = 'cubic-bezier(0.16,1,0.3,1)';
        }, 10);
      })(c, i);
    });
  }

  // ── Initialise on load ───────────────────────────────────────
  window.addEventListener('load', function() {
    // Count-up for all visible KPI numbers
    var kpis = document.querySelectorAll('[data-kpi],.sc-n');
    kpis.forEach(function(el) { countUpEl(el, 900); });

    // Stagger the initial overview cards
    var overview = document.getElementById('view-overview');
    if (overview) staggerCards(overview);

    // Intercept goView to stagger on each tab switch
    if (typeof window.goView === 'function') {
      var _origGoView = window.goView;
      window.goView = function(name, btn) {
        _origGoView(name, btn);
        setTimeout(function() {
          var v = document.getElementById('view-' + name);
          if (v) staggerCards(v);
        }, 30);
      };
    }

    // Add .sb-open class after sidebar opens so re-show animation
    // doesn't loop (polish.css resets animation on .sb-open)
    var sb = document.getElementById('sb');
    if (sb) setTimeout(function(){ sb.classList.add('sb-open'); }, 400);
  });

  try{
    document.body.classList.add('light');
    var _tb=document.getElementById('theme-btn'); if(_tb) _tb.style.display='none';
    /* Inject light-mode overrides for .fp-tab bar that beat engine CSS */
    var sty = document.createElement('style');
    sty.textContent = 'body.light #view-flowproto > div[style*="07101a"]{background:#ffffff!important;border-bottom:1px solid #e2e8f0!important}' +
      'body.light .fp-tab{background:none!important;box-shadow:none!important;color:#475569!important;border-bottom:2px solid transparent!important}' +
      'body.light .fp-tab.on{color:#7C3AED!important;border-bottom-color:#7C3AED!important}' +
      'body.light .fp-tab:hover{color:#111827!important}';
    document.head.appendChild(sty);
  }catch(e){}
  function uiCleanup(){
    try{
      var chs=document.querySelectorAll('.card .ch');
      for(var i=0;i<chs.length;i++){
        var _t=(chs[i].textContent||'').trim();
        if(_t.indexOf('Top Conversations')===0 || _t.indexOf('Services Detected')===0){
          var card=chs[i].closest('.card'); if(card) card.remove();
        }
      }
      var labels=document.querySelectorAll('.sc .sc-l');
      for(var j=0;j<labels.length;j++){
        if((labels[j].textContent||'').trim()==='Total Packets'){
          var sc=labels[j].closest('.sc'); if(sc) sc.remove();
        }
      }
      var ex=document.getElementById('sbm-explain');
      if(ex){
        var exPanel=document.getElementById('sbp-explain');
        var wasActive=exPanel && exPanel.classList.contains('on');
        ex.remove();
        if(wasActive && typeof showSbMode==='function'){ showSbMode('insights'); }
      }
      rebuildServices();
    }catch(e){}
  }
  function injectInsightsBtn(){
    if(document.getElementById('nb-v2')) return;
    var nav=document.querySelector('nav.nav'); if(!nav) return;
    var a=document.createElement('a');
    a.id='nb-v2'; a.href='/v2'; a.className='nav-btn';
    a.title='Open Network Insights dashboard';
    a.textContent='\ud83d\udcca Network Insights';
    a.style.cssText='color:#fff;background:linear-gradient(135deg,#7C3AED,#2563EB);text-decoration:none';
    nav.appendChild(a);
  }
  /* ── Feedback tab (top toolbar) ─────────────────────────────── */
  var FEEDBACK_RCPTS = 'ajasim@extremenetworks.com,akskumar@extremenetworks.com,hramaiah@extremenetworks.com';
  function injectFeedbackBtn(){
    if(document.getElementById('nb-feedback')) return;
    /* 3-column layout: the toolbar is <div id="hdr">; place the button in the
       same flex row as the AI Analyst toggle. Fall back to nav.nav (old
       layout) or #hdr itself. */
    var ai=document.getElementById('ai-analyst-toggle');
    var host=(ai && ai.parentElement) || document.querySelector('nav.nav') || document.getElementById('hdr');
    if(!host) return;
    var a=document.createElement('a');
    a.id='nb-feedback'; a.href='#';
    a.title='Send feedback to the analyser team';
    a.textContent='💬 Feedback';
    /* flex:0 0 auto + inline-flex so the button never stretches to fill the
       header row and never squeezes its neighbours */
    a.style.cssText='display:inline-flex;flex:0 0 auto;align-items:center;gap:6px;color:#fff;'
      +'background:linear-gradient(135deg,#059669,#0d9488);text-decoration:none;cursor:pointer;'
      +'border-radius:8px;padding:7px 12px;font:600 11px sans-serif;white-space:nowrap;'
      +'width:auto;max-width:110px;box-sizing:border-box';
    a.onclick=function(e){ e.preventDefault(); openFeedbackModal(); };
    host.appendChild(a);
  }
  function openFeedbackModal(){
    var m=document.getElementById('feedback-modal');
    if(!m){
      m=document.createElement('div');
      m.id='feedback-modal';
      m.style.cssText='position:fixed;inset:0;background:rgba(15,23,42,.55);display:flex;align-items:center;justify-content:center;z-index:9999';
      m.innerHTML =
        '<div style="background:#fff;color:#0f172a;border-radius:12px;box-shadow:0 20px 50px rgba(0,0,0,.35);width:min(520px,92vw);padding:20px 22px">'
        +'<div style="font:700 15px sans-serif;margin-bottom:4px">💬 Send Feedback</div>'
        +'<div style="font:400 11px sans-serif;color:#64748b;margin-bottom:12px">'
        +'Mailed to: <b>ajasim@extremenetworks.com</b>, <b>akskumar@extremenetworks.com</b>, <b>hramaiah@extremenetworks.com</b></div>'
        +'<textarea id="feedback-text" placeholder="Describe your feedback, issue, or suggestion…" '
        +'style="width:100%;min-height:140px;box-sizing:border-box;border:1px solid #cbd5e1;border-radius:8px;padding:10px;'
        +'font:400 13px sans-serif;resize:vertical;outline-color:#7C3AED;background:#fff;color:#0f172a"></textarea>'
        +'<div style="display:flex;justify-content:flex-end;gap:8px;margin-top:14px">'
        +'<button id="feedback-cancel" style="background:#f1f5f9;border:1px solid #cbd5e1;color:#334155;padding:8px 16px;border-radius:8px;font:600 12px sans-serif;cursor:pointer">Cancel</button>'
        +'<button id="feedback-send" style="background:linear-gradient(135deg,#059669,#0d9488);border:none;color:#fff;padding:8px 18px;border-radius:8px;font:700 12px sans-serif;cursor:pointer">📧 Mail Feedback</button>'
        +'</div></div>';
      document.body.appendChild(m);
      m.addEventListener('click',function(e){ if(e.target===m) m.style.display='none'; });
      document.addEventListener('keydown',function(e){ if(e.key==='Escape') m.style.display='none'; });
      document.getElementById('feedback-cancel').onclick=function(){ m.style.display='none'; };
      document.getElementById('feedback-send').onclick=function(){
        var ta=document.getElementById('feedback-text');
        var txt=(ta.value||'').trim();
        if(!txt){ ta.focus(); ta.style.borderColor='#ef4444'; return; }
        var subject='AI PCAP Analyser — Feedback';
        var body=txt+'\n\n—\nSent from AI PCAP Analyser ('+location.origin+')';
        window.location.href='mailto:'+FEEDBACK_RCPTS
          +'?subject='+encodeURIComponent(subject)
          +'&body='+encodeURIComponent(body);
        if(typeof showToast==='function') showToast('Opening your mail client…','info');
        m.style.display='none';
      };
    } else {
      m.style.display='flex';
    }
    var ta=document.getElementById('feedback-text');
    if(ta){ ta.style.borderColor='#cbd5e1'; ta.focus(); }
  }
  function injectNavExtras(){ injectInsightsBtn(); injectFeedbackBtn(); }
  if(document.readyState==='loading'){ document.addEventListener('DOMContentLoaded',injectNavExtras); }
  else{ injectNavExtras(); }
  var SVC_PORTS={20:'FTP-Data',21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',37:'TIME',49:'TACACS',53:'DNS',67:'DHCP',68:'DHCP',69:'TFTP',80:'HTTP',88:'Kerberos',110:'POP3',123:'NTP',143:'IMAP',161:'SNMP',162:'SNMP-Trap',179:'BGP',389:'LDAP',443:'HTTPS',445:'SMB',514:'Syslog',520:'RIP',546:'DHCPv6',547:'DHCPv6',636:'LDAPS',993:'IMAPS',995:'POP3S',1812:'RADIUS',1813:'RADIUS-Acct',3306:'MySQL',3389:'RDP',5060:'SIP',5353:'mDNS',5432:'PostgreSQL',8080:'HTTP-Proxy',8443:'HTTPS-Alt'};
  function _svcOf(p){
    var s=(p.service||'').trim(); if(s) return s;
    var sp=parseInt(p.src_port,10), dp=parseInt(p.dst_port,10);
    if(SVC_PORTS[dp]) return SVC_PORTS[dp];
    if(SVC_PORTS[sp]) return SVC_PORTS[sp];
    var pr=(p.proto||'').trim();
    if(pr && pr!=='TCP' && pr!=='UDP' && pr!=='IP' && pr!=='IPv6') {
      if(!isNaN(sp)||!isNaN(dp)) return pr;
    }
    var lo=Math.min(isNaN(sp)?65535:sp, isNaN(dp)?65535:dp);
    if(lo<1024 && lo>0) return 'port '+lo;
    return null;
  }
  function rebuildServices(){
    /* The Trap Analysis page must never show a Services Detected card —
       remove any stray one that a previous rebuild inserted there. */
    var stray=document.querySelectorAll('#view-traps .card .ch');
    for(var s=0;s<stray.length;s++){
      if((stray[s].textContent||'').trim().indexOf('Services Detected')===0){
        var sc=stray[s].closest('.card'); if(sc) sc.remove();
      }
    }
    if(typeof ALL_PKTS==='undefined' || !ALL_PKTS) return;
    var pkts=Array.isArray(ALL_PKTS)?ALL_PKTS:Object.values(ALL_PKTS);
    var counts={};
    for(var k=0;k<pkts.length;k++){
      var svc=_svcOf(pkts[k]||{});
      if(svc) counts[svc]=(counts[svc]||0)+1;
    }
    var entries=Object.keys(counts).map(function(s){return [s,counts[s]];}).sort(function(a,b){return b[1]-a[1];});
    var chips=entries.length ? entries.map(function(e){
      return '<span style="display:inline-flex;align-items:center;gap:5px;background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:3px 10px;margin:3px;font:600 11px var(--mono)"><span style="color:var(--acc)">'+e[0]+'</span><span style="color:var(--muted)">'+e[1]+'</span></span>';
    }).join('') : '<span style="color:var(--muted);font-size:12px">None detected</span>';
    var chs=document.querySelectorAll('.card .ch'), ch=null;
    for(var i=0;i<chs.length;i++){
      if((chs[i].textContent||'').trim().indexOf('Services Detected')===0){ ch=chs[i]; break; }
    }
    if(ch){
      var body=ch.parentElement.querySelector('.cb');
      if(body) body.innerHTML='<div style="display:flex;flex-wrap:wrap;gap:2px">'+chips+'</div>';
      var cnt=ch.querySelector('.cnt'); if(cnt) cnt.textContent=entries.length;
    } else {
      /* Insert only into the Overview view — inserting after the last card
         in the document used to land the card at the bottom of the Trap
         Analysis page. */
      var allCards=document.querySelectorAll('#view-overview .card');
      if(!allCards.length) return;
      var lastCard=allCards[allCards.length-1];
      var div=document.createElement('div');
      div.className='card';
      div.innerHTML='<div class="ch"><span>Services Detected</span><span class="cnt" style="margin-left:6px;background:var(--acc);color:#000;border-radius:10px;padding:1px 7px;font:700 11px var(--mono)">'+entries.length+'</span></div><div class="cb"><div style="display:flex;flex-wrap:wrap;gap:2px">'+chips+'</div></div>';
      lastCard.parentNode.insertBefore(div, lastCard.nextSibling);
    }
  }
  if(document.readyState==='loading'){ document.addEventListener('DOMContentLoaded',uiCleanup); }
  else{ uiCleanup(); }

  /* ── Protocol Summary section — force white background ───────── */
  function _whiteProtoSection() {
    var WHITE = '#ffffff', DARK = '#1e293b', MUTED = '#64748b', BORDER = '#e2e8f0';

    /* 1. Force white on any .card whose .ch contains "Protocol" */
    document.querySelectorAll('.card').forEach(function(card) {
      var hdr = card.querySelector('.ch,.card-header,[class*="header"]');
      if(!hdr) return;
      var txt = (hdr.textContent||'').toLowerCase();
      if(txt.indexOf('protocol') < 0) return;
      card.style.background = WHITE;
      card.style.color = DARK;
      var cb = card.querySelector('.cb,.card-body,[class*="body"]');
      if(cb){ cb.style.background = WHITE; cb.style.color = DARK; }
    });

    /* 2. Force white on .ptab-bar, .ptab, .pcap-tab, .pcnt */
    document.querySelectorAll('.ptab-bar,.pcap-tab-bar').forEach(function(el){
      el.style.background = '#f1f5f9'; el.style.color = DARK;
    });
    document.querySelectorAll('.ptab,.pcap-tab').forEach(function(el){
      el.style.color = DARK;
      if(!el.classList.contains('active') && !el.classList.contains('on'))
        el.style.background = WHITE;
    });
    document.querySelectorAll('.pcnt').forEach(function(el){
      el.style.background = '#f1f5f9';
      el.style.color = '#334155';
    });

    /* 2b. Force light on .fp-tab bar (Protocol Stats / Flow Diagram tabs) */
    var fpTabs = document.querySelectorAll('.fp-tab');
    if(fpTabs.length > 0){
      var fpBar = fpTabs[0].parentElement;
      if(fpBar){
        fpBar.style.background = WHITE;
        fpBar.style.borderBottom = '1px solid ' + BORDER;
      }
    }
    fpTabs.forEach(function(el){
      el.style.background = 'none';
      if(el.classList.contains('on')){
        el.style.color = '#7C3AED';
        el.style.borderBottomColor = '#7C3AED';
        el.style.boxShadow = 'none';
      } else {
        el.style.color = MUTED;
        el.style.borderBottomColor = 'transparent';
        el.style.boxShadow = 'none';
      }
    });

    /* 3. Force white on protocol table #pt */
    var pt = document.getElementById('pt');
    if(pt){
      pt.style.background = WHITE; pt.style.color = DARK;
      pt.querySelectorAll('th').forEach(function(th){
        th.style.background = '#f1f5f9'; th.style.color = '#0f172a';
        th.style.borderBottom = '1px solid '+BORDER;
      });
      pt.querySelectorAll('td').forEach(function(td){
        td.style.color = DARK;
        var cur = (td.style.background||'').toLowerCase();
        /* only reset dark backgrounds — leave coloured anomaly rows alone */
        if(!cur || cur === 'transparent' || cur.indexOf('0b1020') >= 0 ||
           cur.indexOf('111827') >= 0 || cur.indexOf('var(--') >= 0)
          td.style.background = WHITE;
      });
    }
  }

  document.addEventListener('DOMContentLoaded', function(){ setTimeout(_whiteProtoSection, 300); });
  if(document.readyState !== 'loading') setTimeout(_whiteProtoSection, 300);
  /* Re-run on any navigation or visibility change */
  setInterval(function(){
    var fp = document.getElementById('view-flowproto');
    if(fp && fp.offsetParent !== null) _whiteProtoSection();
  }, 500);

  document.addEventListener('click', function(e){
    var el = e.target.closest('.ptab,.pcap-tab,.fp-tab,[class*="tab-btn"]');
    if(!el) return;
    if(el.classList.contains('pcap-tab') || el.closest('.pcap-tab-bar')){
      var bar = el.closest('.pcap-tab-bar') || (el.parentElement);
      if(bar){
        var siblings = bar.querySelectorAll('.pcap-tab');
        for(var i=0;i<siblings.length;i++){
          siblings[i].classList.remove('active','on');
          siblings[i].style.borderBottom = '';
          siblings[i].style.color = '';
        }
        el.classList.add('active');
      }
    }
    setTimeout(_whiteProtoSection, 150);
  });

  /* ── Flow diagram protocol colour coding ─────────────────────── */
  function _colorFlowDiagram() {
    // Read from the canonical CMAP global (serialized from Python PROTO_COLORS).
    var COLORS = (typeof CMAP !== 'undefined') ? CMAP : {
      'ARP':'#f59e0b','LLDP':'#8b5cf6','TCP':'#3b82f6','UDP':'#10b981',
      'ICMP':'#ef4444','DNS':'#fbbf24','DHCP':'#4ade80','STP':'#84cc16',
      'BGP':'#818cf8','IGMP':'#ec4899',
    };
    // REQ/DAT are flow-diagram pseudo-protocols not in CMAP — add locally.
    if (!COLORS['REQ']) COLORS = Object.assign({}, COLORS, {'REQ':'#f59e0b','DAT':'#94a3b8'});

    /* 1. Force white bg on all flow/sequence containers */
    document.querySelectorAll(
      '[id*="flow"],[id*="seq"],[class*="flow"],[class*="seq"],[class*="diagram"]'
    ).forEach(function(el){
      el.style.background = '#ffffff';
      el.style.color = '#1e293b';
    });

    /* 2. Colour SVG text + parent group lines/paths */
    document.querySelectorAll('svg text').forEach(function(el){
      var txt = (el.textContent||'').trim().toUpperCase().split(/ /)[0];
      var col = COLORS[txt];
      if(!col){
        for(var p in COLORS){ if(txt.indexOf(p)===0){ col=COLORS[p]; break; } }
      }
      if(col){
        el.style.fill = col;
        el.setAttribute('fill', col);
        el.setAttribute('data-proto', txt);
        el.style.fontWeight = '700';
        var g = el.closest('g');
        if(g){
          g.setAttribute('data-proto', txt);
          g.querySelectorAll('line,path,polyline').forEach(function(ln){
            ln.classList.add('arrow-line');
            ln.style.stroke = col;
            ln.setAttribute('stroke', col);
            ln.style.strokeWidth = '2';
          });
          g.querySelectorAll('polygon').forEach(function(pg){
            pg.classList.add('arrow-head');
            pg.style.fill = col;
            pg.setAttribute('fill', col);
          });
        }
      } else {
        /* non-protocol text — ensure readable on white */
        var cur = el.getAttribute('fill')||el.style.fill||'';
        if(cur==='white'||cur==='#fff'||cur==='#ffffff'){
          el.style.fill='#334155'; el.setAttribute('fill','#334155');
        }
      }
    });

    /* 3. Colour protocol badge pills in packet table */
    document.querySelectorAll(
      '.proto-badge,.pkt-badge,[class*="badge"],[class*="pill"],[class*="proto-tag"]'
    ).forEach(function(el){
      /* Packet-table pills are already styled by the canonical .pkt-pill CSS
         (light tint + coloured text + border, driven by --pc from pc()).
         Leave them alone so every protocol renders identically — a solid
         fill here would only apply to protocols present in COLORS, which
         is what made known protocols look filled and EDP look light. */
      if(el.classList.contains('pkt-pill')) return;
      var txt = (el.textContent||'').trim().toUpperCase();
      var col = COLORS[txt];
      if(!col) for(var p in COLORS){ if(txt.indexOf(p)===0){col=COLORS[p];break;} }
      if(col){
        el.style.background = col;
        el.style.color = (col==='#f59e0b'||col==='#22d3ee'||col==='#84cc16') ? '#000' : '#fff';
        el.style.fontWeight = '800';
        el.style.borderRadius = '6px';
        el.style.padding = '2px 7px';
      }
    });

    /* 4. Fix white-on-white text in SVG */
    document.querySelectorAll('svg').forEach(function(svg){
      svg.style.background = '#ffffff';
      svg.querySelectorAll('[fill="white"],[fill="#fff"],[fill="#ffffff"]').forEach(function(el){
        if(el.tagName.toLowerCase() !== 'rect') return;
        el.setAttribute('fill','#f8fafc');
      });
    });

    /* 5. Normalise REQ/DAT badges to show actual protocol */
    document.querySelectorAll(
      '.pkt-badge,[class*="badge"],[class*="pill"]'
    ).forEach(function(el){
      if(el.classList.contains('pkt-pill')) return;  /* canonical CSS owns these */
      var row = el.closest('tr,[class*="row"]');
      if(!row) return;
      var protoCell = row.querySelector('td:nth-child(3),[class*="proto"]');
      if(!protoCell) return;
      var proto = (protoCell.textContent||'').trim().toUpperCase().split(/ /)[0];
      if(proto && COLORS[proto] && el.textContent.trim().toUpperCase() !== proto){
        el.textContent = proto;
        var col = COLORS[proto];
        el.style.background = col;
        el.style.color = (col==='#f59e0b'||col==='#22d3ee') ? '#000' : '#fff';
      }
    });
  }

  /* Run immediately + second pass after lazy render */
  setTimeout(_colorFlowDiagram, 300);
  setTimeout(_colorFlowDiagram, 900);

  document.addEventListener('click', function(){ setTimeout(_colorFlowDiagram, 300); });

  try {
    new MutationObserver(function(muts){
      var relevant = muts.some(function(m){
        return Array.from(m.addedNodes).some(function(n){
          return n.nodeName==='svg'||n.nodeName==='g'||n.nodeName==='text'||
                 (n.querySelector&&(n.querySelector('svg,g,text')));
        });
      });
      if(relevant) setTimeout(_colorFlowDiagram, 150);
    }).observe(document.body,{childList:true,subtree:true});
  } catch(e){}
})();
