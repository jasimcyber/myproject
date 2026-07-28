(function(){
  var _nid   = 1;
  var _timer = null;

  /* \u2500\u2500 HTML escape \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  function esc(s){
    return String(s==null?'':s).replace(/[&<>"']/g,function(c){
      return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
    });
  }

  /* \u2500\u2500 Sync the Go button label/state to row count \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  function _sync(){
    var rows = document.querySelectorAll('#sw-list .sw-row');
    var n = rows.length;
    var btn = document.getElementById('sw-go-btn');
    var note = document.getElementById('sw-go-note');
    var addBtn = document.getElementById('sw-add-btn');
    if(!btn) return;
    /* disable Add if at max */
    if(addBtn) addBtn.disabled = (n >= 5);
    /* check all IPs filled */
    var allFilled = true;
    rows.forEach(function(row){
      var ip = ((row.querySelector('.sw-ip')||{}).value||'').trim();
      if(!ip) allFilled = false;
    });
    btn.disabled = (n === 0 || !allFilled);
    if(n === 0){
      btn.innerHTML = '&#9654; Start Capture';
      if(note) note.innerHTML = '';
    } else if(n === 1){
      btn.innerHTML = '&#9654; Start Capture';
      if(note) note.innerHTML = allFilled ? '' : '<span style="color:var(--err,#ef4444);font:600 11px var(--sans)">Enter switch IP to continue</span>';
    } else {
      btn.innerHTML = '&#9654; Start simultaneous capture';
      if(note) note.innerHTML = allFilled
        ? '<span class="sw-sim-badge">&#9889;&nbsp;'+n+' switches in parallel</span>'
        : '<span style="color:var(--err,#ef4444);font:600 11px var(--sans)">Fill all switch IPs to continue</span>';
    }
  }

  /* \u2500\u2500 Re-number row badges \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  function _renum(){
    var rows = document.querySelectorAll('#sw-list .sw-row');
    rows.forEach(function(row, i){
      var nb = row.querySelector('.sw-num');
      if(nb) nb.textContent = '#'+(i+1);
      var rm = row.querySelector('.sw-rm');
      if(rm) rm.style.visibility = (rows.length <= 1) ? 'hidden' : 'visible';
    });
    _sync();
  }

  /* \u2500\u2500 Add a row \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  window.swAddRow = function(cfg){
    if(document.querySelectorAll('#sw-list .sw-row').length >= 5){
      _status('<div class="sw-card fail">&#9888; Maximum 5 switches allowed.</div>');
      return;
    }
    cfg = cfg || {};
    var id  = 'r' + (_nid++);
    var div = document.createElement('div');
    div.className = 'sw-row';
    div.id = 'sw-row-'+id;
    div.innerHTML =
      '<span class="sw-num">#1</span>'
    + '<button type="button" class="sw-rm" onclick="swRem(\''+id+'\')" title="Remove">&#10005;</button>'
    /* Row 1: IP + Username + Password */
    + '<div class="sw-top-row">'
    +   '<div class="sw-fg">'
    +     '<label>Switch IP <span style="color:var(--err,#ef4444)">*</span></label>'
    +     '<input class="sw-ip" placeholder="e.g. 10.127.11.165" value="'+esc(cfg.ip||'')+'">'
    +   '</div>'
    +   '<div class="sw-fg">'
    +     '<label>Username</label>'
    +     '<input class="sw-user" value="'+esc(cfg.user||'admin')+'">'
    +   '</div>'
    +   '<div class="sw-fg">'
    +     '<label>Password</label>'
    +     '<input class="sw-pass" type="password" placeholder="(empty)">'
    +   '</div>'
    + '</div>'
    /* Row 2: Capture Target full width */
    + '<div class="sw-fg">'
    +   '<label>Capture Target <span style="color:var(--err,#ef4444)">*</span></label>'
    +   '<select class="sw-tgt" onchange="swMode(this)">'
    +     '<option value="port">Port (e.g. 1, 48, 1:2)</option>'
    +     '<option value="vlan">VLAN</option>'
    +     '<option value="interface">Interface</option>'
    +   '</select>'
    + '</div>'
    /* Row 3: Port + VLAN (port mode only) */
    + '<div class="sw-sub-row sw-gp">'
    +   '<div class="sw-fg"><label>Port</label><input class="sw-port" value="'+esc(cfg.port||'1')+'" placeholder="1"></div>'
    +   '<div class="sw-fg"><label>VLAN</label><input class="sw-vlan" value="'+esc(cfg.vlan||'default')+'" list="sw-vlan-dl"></div>'
    + '</div>'
    /* VLAN name row (vlan mode, hidden) */
    + '<div class="sw-fg sw-gv" style="display:none">'
    +   '<label>VLAN Name</label><input class="sw-vname" list="sw-vlan-dl" placeholder="e.g. Default">'
    + '</div>'
    /* Interface row (interface mode, hidden) */
    + '<div class="sw-fg sw-gi" style="display:none">'
    +   '<label>Interface</label><input class="sw-iface" list="sw-iface-dl" placeholder="e.g. mgmt0">'
    + '</div>'
    /* Duration — always visible regardless of capture target mode */
    + '<div class="sw-fg">'
    +   '<label>Duration (sec)</label><input class="sw-dur" type="number" value="'+esc(cfg.dur||10)+'" min="3" max="120">'
    + '</div>'
    /* Row 4: Protocol (SSH only — Telnet retained in backend but not exposed) */
    + '<div class="sw-fg">'
    +   '<label>Protocol</label>'
    +   '<select class="sw-proto">'
    +     '<option value="ssh" selected>SSH</option>'
    +   '</select>'
    +   '<span style="font:400 11px var(--sans);color:var(--muted);margin-top:4px;display:block">'
    +     '&#128274; SSH must be enabled on the switch to perform secure packet capture.'
    +   '</span>'
    + '</div>';

    /* pre-select mode if given */
    if(cfg.tgt === 'vlan')      div.querySelector('.sw-tgt').value = 'vlan';
    else if(cfg.tgt === 'interface') div.querySelector('.sw-tgt').value = 'interface';

    document.getElementById('sw-list').appendChild(div);
    /* live IP validation */
    div.querySelector('.sw-ip').addEventListener('input', _sync);
    _renum();
    swMode(div.querySelector('.sw-tgt'));  /* apply mode visibility */
  };

  /* \u2500\u2500 Remove a row \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  window.swRem = function(id){
    if(document.querySelectorAll('#sw-list .sw-row').length <= 1) return;
    var el = document.getElementById('sw-row-'+id);
    if(el){ el.remove(); _renum(); }
  };

  /* \u2500\u2500 Toggle port/vlan/interface fields \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  window.swMode = function(sel){
    var row = sel.closest('.sw-row'), m = sel.value;
    row.querySelectorAll('.sw-gp').forEach(function(e){ e.style.display = m==='port'      ?'flex':'none'; });
    row.querySelectorAll('.sw-gv').forEach(function(e){ e.style.display = m==='vlan'      ?'':'none'; });
    row.querySelectorAll('.sw-gi').forEach(function(e){ e.style.display = m==='interface' ?'':'none'; });
  };

  /* \u2500\u2500 Read all row values \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  function _gather(){
    var out = [];
    document.querySelectorAll('#sw-list .sw-row').forEach(function(row){
      var ip = ((row.querySelector('.sw-ip')||{}).value||'').trim();
      if(!ip) return;
      var m = (row.querySelector('.sw-tgt')||{}).value||'port';
      var c = {
        switch_ip:     ip,
        user:          ((row.querySelector('.sw-user')||{}).value||'admin').trim(),
        password:      (row.querySelector('.sw-pass')||{}).value||'',
        duration:      parseInt((row.querySelector('.sw-dur')||{}).value)||10,
        protocol:      ((row.querySelector('.sw-proto')||{}).value||'auto'),
        sw_port:       '1', vlan:'default', sw_interface:'', vlan_only:false,
      };
      if(m === 'port'){
        c.sw_port = ((row.querySelector('.sw-port')||{}).value||'1').trim();
        c.vlan    = ((row.querySelector('.sw-vlan')||{}).value||'default').trim();
      } else if(m === 'vlan'){
        c.vlan      = ((row.querySelector('.sw-vname')||{}).value||'default').trim();
        c.vlan_only = true;
      } else if(m === 'interface'){
        c.sw_interface = ((row.querySelector('.sw-iface')||{}).value||'').trim();
      }
      out.push(c);
    });
    return out;
  }

  /* \u2500\u2500 Go \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  window.swGo = function(){
    var sw = _gather();
    if(sw.length === 0){
      _status('<div class="sw-card fail">&#9888; Enter at least one switch IP.</div>');
      return;
    }
    /* capture duration for progress interpolation */
    _capDuration = sw.reduce(function(mx,s){ return Math.max(mx, s.duration||10); }, 10);
    _swState = {};  /* reset per-switch sub-phase state */
    _doMulti(sw);
  };

  function _status(html){ var el = document.getElementById('sw-status'); if(el) el.innerHTML = html; }

  function _stopBtn(show){
    var b = document.getElementById('sw-stop-btn');
    if(b){ b.style.display = show ? '' : 'none'; b.disabled = false; }
  }

  window.swStop = function(){
    var b = document.getElementById('sw-stop-btn');
    if(b){ b.disabled = true; b.textContent = '\u23f3 Stopping\u2026'; }
    fetch('/api/multi2-stop',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})
      .then(function(r){ return r.json(); })
      .then(function(d){
        if(d.ok){
          _status('<div class="sw-card" style="border-left-color:var(--err,#EF4444)">'
            + '&#9632; Stop requested \u2014 waiting for active sessions to close\u2026</div>');
        } else {
          _stopBtn(false);
        }
      })
      .catch(function(){ _stopBtn(false); });
  };

  /* \u2500\u2500 Progress helpers \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  /* \u2500\u2500 Sub-phase message sequences per backend phase \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  var _SUB_PHASES = {
    'Queued': [
      { pct:5,  msg:'Waiting in queue\u2026' },
      { pct:8,  msg:'Preparing capture session\u2026' },
    ],
    'Connecting': [
      { pct:12, msg:'Resolving switch address\u2026' },
      { pct:15, msg:'Opening TCP connection to switch\u2026' },
      { pct:18, msg:'Negotiating SSH/Telnet handshake\u2026' },
      { pct:22, msg:'Authenticating credentials\u2026' },
      { pct:25, msg:'Session established \u2014 preparing capture\u2026' },
    ],
    'Capturing on switch': [
      { pct:28, msg:'SSH session active \u2014 recording live packets on switch port' },
      { pct:32, msg:'Packets flowing through capture buffer\u2026' },
      { pct:37, msg:'Monitoring frame headers and payload sizes\u2026' },
      { pct:42, msg:'Tracking TCP sessions and UDP streams\u2026' },
      { pct:47, msg:'Detecting protocol patterns in traffic\u2026' },
      { pct:51, msg:'Capture buffer filling \u2014 almost done recording\u2026' },
      { pct:54, msg:'Finalising packet capture on switch\u2026' },
    ],
    'Capturing': [
      { pct:28, msg:'Recording live packets\u2026' },
      { pct:35, msg:'Monitoring traffic on target port\u2026' },
      { pct:42, msg:'Tracking active sessions\u2026' },
      { pct:49, msg:'Capture buffer filling\u2026' },
      { pct:54, msg:'Finalising capture\u2026' },
    ],
    'Parsing packets': [
      { pct:58, msg:'Reading PCAP file from switch\u2026' },
      { pct:61, msg:'Decoding Ethernet frame headers\u2026' },
      { pct:64, msg:'Parsing IP/TCP/UDP layers\u2026' },
      { pct:67, msg:'Reconstructing packet sequence\u2026' },
      { pct:69, msg:'Building packet index\u2026' },
    ],
    'tshark enrichment': [
      { pct:72, msg:'Running Wireshark dissectors\u2026' },
      { pct:75, msg:'Decoding application-layer protocols\u2026' },
      { pct:78, msg:'Enriching DNS, HTTP, TLS metadata\u2026' },
      { pct:81, msg:'Cross-referencing conversation streams\u2026' },
      { pct:83, msg:'Finalising protocol decode\u2026' },
    ],
    'Analysing': [
      { pct:86, msg:'AI classifying traffic patterns\u2026' },
      { pct:88, msg:'Scoring anomaly risk per flow\u2026' },
      { pct:90, msg:'Detecting port scans and unusual behaviour\u2026' },
      { pct:92, msg:'Building topology and conversation map\u2026' },
      { pct:93, msg:'Finalising AI analysis\u2026' },
    ],
    'Merging': [
      { pct:94, msg:'Merging captures across switches\u2026' },
      { pct:96, msg:'Aligning timestamps across switch clocks\u2026' },
      { pct:97, msg:'Deduplicating overlapping flows\u2026' },
      { pct:98, msg:'Building unified topology view\u2026' },
      { pct:99, msg:'Almost ready\u2026' },
    ],
  };

  /* \u2500\u2500 Per-switch sub-phase state \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  var _swState = {};   /* ip \u2192 { phase, subIdx, pct, msg, lastPhaseChange, lastTick } */
  var _capDuration = 10;

  function _matchPhase(phaseStr) {
    if(!phaseStr) return 'Queued';
    if(_SUB_PHASES[phaseStr]) return phaseStr;
    for(var k in _SUB_PHASES){
      if(phaseStr.toLowerCase().indexOf(k.toLowerCase()) === 0) return k;
    }
    return null;
  }

  function _tickState(ip, backendPhase, done, error) {
    var now = Date.now();
    var st  = _swState[ip] || { phase:'', subIdx:0, pct:0, msg:'', lastPhaseChange:now, lastTick:now };

    if(error){ st.pct=100; st.msg=error; st.phase='Error'; _swState[ip]=st; return st; }
    if(done) { st.pct=100; st.msg='Capture complete \u2014 ready to view'; st.phase='Done'; _swState[ip]=st; return st; }

    var key = _matchPhase(backendPhase);
    if(!key){ st.msg = backendPhase||'Working\u2026'; _swState[ip]=st; return st; }

    /* phase changed \u2014 reset sub-index */
    if(st.phase !== key){
      st.phase = key;
      st.subIdx = 0;
      st.lastPhaseChange = now;
      st.lastTick = now;
    }

    var subs = _SUB_PHASES[key];

    /* advance sub-phase on a timer:
       capturing phase: spread sub-phases evenly over capture duration
       other phases: every 2.5s */
    var tickMs = (key === 'Capturing on switch' || key === 'Capturing')
      ? (_capDuration * 1000) / subs.length
      : 2500;

    if(now - st.lastTick >= tickMs && st.subIdx < subs.length - 1){
      st.subIdx++;
      st.lastTick = now;
    }

    var sub = subs[st.subIdx];
    /* never go backwards */
    st.pct = Math.max(st.pct, sub.pct);
    st.msg = sub.msg;
    _swState[ip] = st;
    return st;
  }

  function _buildProgCard(ip, s) {
    var st     = _tickState(ip, s.phase, s.done, s.error);
    var pct    = st.pct;
    var msg    = st.msg;
    var phase  = s.error ? 'Error' : (s.done ? 'Done' : (s.phase||'Queued'));
    var isDone = s.done && !s.error;
    var isFail = !!s.error;
    var cls    = 'sw-prog-card' + (isDone?' done':'') + (isFail?' fail':'');
    var icon   = isFail ? '&#9888;' : (isDone ? '&#10003;' : '&#9654;');
    var pctCol = isFail ? 'var(--err,#EF4444)' : (isDone ? 'var(--ok,#10B981)' : 'var(--acc)');

    return '<div class="'+cls+'">'
      + '<div class="sw-prog-header">'
      +   '<span class="sw-prog-ip">'+esc(ip)+'</span>'
      +   '<span style="display:flex;align-items:center;gap:8px">'
      +     '<span style="font-size:14px">'+icon+'</span>'
      +     '<span class="sw-prog-pct" style="color:'+pctCol+'">'+pct+'%</span>'
      +   '</span>'
      + '</div>'
      + '<div class="sw-prog-track">'
      +   '<div class="sw-prog-fill" style="width:'+pct+'%"></div>'
      + '</div>'
      + '<div>'
      +   '<div class="sw-prog-phase">'+esc(phase)+'</div>'
      +   '<div class="sw-prog-help">'+esc(msg)+'</div>'
      + '</div>'
      + '</div>';
  }

  /* \u2500\u2500 Single-switch capture \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  function _doSingle(cfg){
    /* Try to delegate to the compiled engine's startCapture() by pre-filling its form */
    try{
      /* The compiled form inputs are still in the DOM (just hidden); locate by name/id */
      var fi  = document.querySelector('[name="switch_ip"],[id="switch_ip"]');
      var fu  = document.querySelector('[name="username"],[id="username"]');
      var fp  = document.querySelector('[name="password"],[id="password"]');
      var fdu = document.querySelector('[name="duration"],[id="duration"]');
      var fpo = document.querySelector('[name="sw_port"],[id="sw_port"]');
      var fvl = document.querySelector('[name="vlan"],[id="vlan"]');
      if(fi)  fi.value  = cfg.switch_ip;
      if(fu)  fu.value  = cfg.user;
      if(fp)  fp.value  = cfg.password;
      if(fdu) fdu.value = cfg.duration;
      if(fpo) fpo.value = cfg.sw_port;
      if(fvl) fvl.value = cfg.vlan;
      if(typeof startCapture === 'function'){
        startCapture();
        return;
      }
    }catch(e){}
    /* Fallback: POST to /api/capture */
    document.getElementById('sw-go-btn').disabled = true;
    _status('<div class="sw-card">Connecting to '+esc(cfg.switch_ip)+'\u2026</div>');
    fetch('/api/capture',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(cfg)})
      .then(function(r){return r.json();})
      .then(function(d){
        if(d.error){ _status('<div class="sw-card fail">&#9888; '+esc(d.error)+'</div>'); document.getElementById('sw-go-btn').disabled=false; }
        else { _timer=setInterval(_pollSingle,800); _pollSingle(); }
      })
      .catch(function(e){ _status('<div class="sw-card fail">&#9888; '+esc(String(e))+'</div>'); document.getElementById('sw-go-btn').disabled=false; });
  }

  function _pollSingle(){
    fetch('/api/capture-status').then(function(r){return r.json();}).then(function(d){
      var ip = (document.querySelector('.sw-ip')||{}).value||'Switch';
      if(d.done){
        clearInterval(_timer);
        document.getElementById('sw-go-btn').disabled = false;
        _stopBtn(false);
        if(d.error){
          _status(_buildProgCard(ip, {error: d.error, done: true, phase:'Error'}));
        } else {
          _status(_buildProgCard(ip, {done: true, phase:'Done'})
            + '<div style="margin-top:10px">'
            + '<a href="/?classic=1" style="color:var(--acc);font:700 13px var(--sans)">View results &rarr;</a>'
            + '</div>');
          setTimeout(function(){ location.href='/?classic=1'; }, 1200);
        }
      } else {
        _status(_buildProgCard(ip, {phase: d.phase||'Capturing on switch...', done: false}));
      }
    }).catch(function(){});
  }

  /* \u2500\u2500 Multi-switch capture \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  /* ── Stored configs for retry ── */
  var _lastMultiConfigs = {};

  function _doMulti(sw){
    _lastMultiConfigs = {};
    sw.forEach(function(c){ _lastMultiConfigs[c.switch_ip] = c; });
    document.getElementById('sw-go-btn').disabled = true;
    _stopBtn(true);
    _status('<div class="sw-card">Launching '+sw.length+' simultaneous captures\u2026</div>');
    fetch('/api/multi2-start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({switches:sw})})
      .then(function(r){return r.json();})
      .then(function(d){
        if(d.error){ _status('<div class="sw-card fail">&#9888; '+esc(d.error)+'</div>'); document.getElementById('sw-go-btn').disabled=false; _stopBtn(false); }
        else{ _timer=setInterval(_pollMulti,800); _pollMulti(); }
      })
      .catch(function(e){ _status('<div class="sw-card fail">&#9888; '+esc(String(e))+'</div>'); document.getElementById('sw-go-btn').disabled=false; _stopBtn(false); });
  }

  function _pollMulti(){
    fetch('/api/multi2-status').then(function(r){return r.json();}).then(function(d){
      var h = '';

      /* ── overall status banner ── */
      if(d.phase && !d.done){
        h += '<div class="sw-card" style="border-left-color:var(--acc);margin-bottom:14px">'
           + '<b>Status:</b> '+esc(d.phase)+'</div>';
      }

      /* ── per-switch progress cards ── */
      h += '<div style="display:flex;flex-direction:column;gap:10px;margin-bottom:14px">';
      for(var ip in (d.switches||{})){
        h += _buildProgCard(ip, d.switches[ip]);
      }
      h += '</div>';

      /* ── done state ── */
      if(d.done){
        clearInterval(_timer);
        document.getElementById('sw-go-btn').disabled = false;
        _stopBtn(false);

        var avail = d.available || [];

        if(d.stopped && avail.length === 0){
          h += '<div class="sw-card" style="border-left-color:var(--err,#EF4444)">'
             + '&#9632; Capture stopped. No data was collected.</div>';
        } else if(avail.length > 0){
          /* success banner */
          var bannerLabel = d.stopped ? 'Stopped — partial results' : (avail.length === 1 ? 'Capture complete' : 'All captures complete');
          h += '<div style="background:color-mix(in srgb,var(--ok,#10B981) 12%,transparent);'
             + 'border:1px solid color-mix(in srgb,var(--ok,#10B981) 30%,transparent);'
             + 'border-radius:10px;padding:14px 18px;margin-bottom:14px;'
             + 'display:flex;align-items:center;gap:12px">'
             + '<span style="font-size:22px">'+(d.stopped ? '&#9632;' : '&#10003;')+'</span>'
             + '<div>'
             + '<div style="font:700 14px var(--sans);color:var(--ok,#10B981)">'+bannerLabel+'</div>'
             + '<div style="font:500 12px var(--sans);color:var(--muted);margin-top:2px">'
             + avail.length+' switch'+(avail.length !== 1 ? 'es' : '')+' captured</div>'
             + '</div></div>';

          /* per-switch result buttons */
          h += '<div style="display:flex;flex-wrap:wrap;gap:8px">';
          for(var i=0;i<avail.length;i++){
            var aip = avail[i];
            h += '<button class="sw-view-btn" '
               + 'style="background:linear-gradient(135deg,var(--acc),var(--acc2));padding:11px 20px;font-size:13px" '
               + 'onclick="swOpen(\'sw_'+esc(aip)+'\')">&#128313; View results — '+esc(aip)+'</button>';
          }
          /* merged view button when 2+ switches captured */
          if(d.merged_ready && avail.length > 1){
            h += '<button class="sw-view-btn" '
               + 'style="background:linear-gradient(135deg,#10B981,#059669);padding:11px 20px;font-size:13px" '
               + 'onclick="swOpen(\'merged\')">&#127760; View Merged Topology ('+
               (d.merged_total||'all')+' packets)</button>';
          }
          h += '</div>';

          /* retry button for failed switches */
          var failedIps = [];
          for(var fip in (d.switches||{})){
            if(d.switches[fip].error) failedIps.push(fip);
          }
          if(failedIps.length > 0){
            h += '<div style="margin-top:14px;padding:14px 18px;'
               + 'background:color-mix(in srgb,var(--err,#EF4444) 8%,transparent);'
               + 'border:1px solid color-mix(in srgb,var(--err,#EF4444) 25%,transparent);'
               + 'border-radius:10px;display:flex;align-items:center;gap:12px;flex-wrap:wrap">'
               + '<div style="flex:1;min-width:200px">'
               + '<div style="font:700 13px var(--sans);color:var(--err,#EF4444)">'
               + failedIps.length+' switch'+(failedIps.length>1?'es':'')+' failed</div>'
               + '<div style="font:400 12px var(--sans);color:var(--muted);margin-top:2px">'
               + failedIps.map(function(x){return esc(x);}).join(', ')+'</div>'
               + '</div>'
               + '<button class="sw-view-btn" '
               + 'style="background:linear-gradient(135deg,#F59E0B,#D97706);padding:11px 20px;font-size:13px;white-space:nowrap" '
               + 'onclick="swRetryFailed()">&#128260; Retry Failed</button>'
               + '</div>';
          }
        } else if(!d.stopped) {
          h += '<div class="sw-card fail">&#9888; No successful captures.'
             + (d.error ? ' '+esc(d.error) : '')+'</div>';

          /* retry all when everything failed */
          var allFailedIps = [];
          for(var fip2 in (d.switches||{})){
            if(d.switches[fip2].error) allFailedIps.push(fip2);
          }
          if(allFailedIps.length > 0){
            h += '<div style="margin-top:10px;text-align:center">'
               + '<button class="sw-view-btn" '
               + 'style="background:linear-gradient(135deg,#F59E0B,#D97706);padding:11px 20px;font-size:13px" '
               + 'onclick="swRetryFailed()">&#128260; Retry All Failed</button>'
               + '</div>';
          }
        }
      }

      _status(h);
    }).catch(function(){});
  }

  window.swOpen = async function(slot){
    await fetch('/api/switch-pcap',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({slot:slot})});
    location.href='/?classic=1';
  };

  /* ── Retry only the failed switches from last multi-capture ── */
  window.swRetryFailed = function(){
    fetch('/api/multi2-status').then(function(r){return r.json();}).then(function(d){
      var retryList = [];
      for(var ip in (d.switches||{})){
        if(d.switches[ip].error && _lastMultiConfigs[ip]){
          retryList.push(_lastMultiConfigs[ip]);
        }
      }
      if(retryList.length === 0){
        _status('<div class="sw-card fail">&#9888; No failed switches with saved config to retry.</div>');
        return;
      }
      _swState = {};
      _doMulti(retryList);
    }).catch(function(e){
      _status('<div class="sw-card fail">&#9888; '+esc(String(e))+'</div>');
    });
  };

  /* \u2500\u2500 Datalists \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
  (function(){
    var frag = document.createDocumentFragment();
    function dl(id, vals){ var d=document.createElement('datalist'); d.id=id; vals.forEach(function(v){ var o=document.createElement('option'); o.value=v; d.appendChild(o); }); frag.appendChild(d); }
    dl('sw-vlan-dl', ['Default','Voice','Data','Management']);
    dl('sw-iface-dl', ['Broadcom','netTx','mgmt0','mgmt0:1']);
    document.body.appendChild(frag);
  })();

  /* \u2500\u2500 Init: hide compiled engine's original form, add first sw row \u2500\u2500\u2500\u2500 */
  function _init(){
    var list = document.getElementById('sw-list');
    if(!list){
      setTimeout(_init, 80);
      return;
    }

    /* Remove old tab-bar artefacts if any prior patch left them */
    ['cap-mode-bar','mc-wrap'].forEach(function(id){
      var el=document.getElementById(id); if(el) el.remove();
    });

    /*
     * JS imperative hide (works in all browsers, including those without
     * CSS :has() support, and catches the flex wrapper div holding our
     * Add/Go buttons which has no id of its own).
     *
     * Strategy: find the .section ancestor that contains #sw-list, then
     * hide every direct child that is NOT:
     *   - an h2 element (the section title)
     *   - #sw-list itself
     *   - #sw-add-btn / #sw-go-btn / #sw-go-note / #sw-status (our injected UI)
     *   - any element that *contains* one of our injected IDs (the flex wrapper
     *     div that wraps sw-add-btn + sw-go-btn + sw-go-note)
     *
     * Hidden elements stay in the DOM so _doSingle() can still read and
     * populate the compiled engine's inputs before calling startCapture().
     */
    try {
      var section = list.closest('.section') || list.parentElement;
      if(section) {
        var ourIds = {'sw-list':1,'sw-actions':1,'sw-status':1};
        var children = section.children;
        for(var i=0; i<children.length; i++) {
          var child = children[i];
          /* Keep h2 heading */
          if(child.tagName === 'H2') continue;
          /* Keep any element whose id is one of ours */
          if(child.id && ourIds[child.id]) continue;
          /* Keep any element that contains one of our ids (e.g. the flex wrapper div) */
          var containsOurs = false;
          for(var oid in ourIds) {
            if(child.querySelector && child.querySelector('#'+oid)) { containsOurs=true; break; }
          }
          if(containsOurs) continue;
          /* Hide everything else (original compiled engine form fields) */
          child.style.setProperty('display','none','important');
        }
      }
    } catch(e) {}

    swAddRow();   /* start with one empty row */
    _sync();
  }

  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',_init);
  else _init();
})();
