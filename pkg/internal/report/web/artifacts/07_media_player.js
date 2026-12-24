  // ──────────── MEDIA player (audio/video) ────────────
  // Flat, quiet controls: no glow, no bouncing visualisation. Playback
  // goes straight through the <audio>/<video> element (the previous
  // MediaElementSource graph could leave the AudioContext suspended =
  // silent playback). Reverse playback, where the element cannot help,
  // runs samples backwards from the decoded AudioBuffer.
  function renderAudioShell(item){
    var src = item.embedded_data_uri || item.external_path || '';
    return '<div class="art-shell" data-kind="audio">'
      + shellHead(item, escapeHtml(item.mime || 'audio/*') + ' · ' + humanSize(item.size||0))
      + '<div class="art-shell-body">'
      +   '<div class="art-spectro-tabs" role="tablist">'
      +     '<button type="button" class="art-spectro-tab is-active" data-atab="player" role="tab">Player</button>'
      +     '<button type="button" class="art-spectro-tab" data-atab="waveform" role="tab">Waveform</button>'
      +     '<button type="button" class="art-spectro-tab" data-atab="spectrogram" role="tab">Spectrogram</button>'
      +   '</div>'
      +   '<div class="art-media" data-apane="player">'
      +     '<div class="art-media-card">'
      +       '<div class="art-media-art" aria-hidden="true">'
      +         '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>'
      +       '</div>'
      +       '<div class="art-media-info">'
      +         '<p class="t">'+escapeHtml(baseName(item.path||item.id))+'</p>'
      +         '<p class="s">'+escapeHtml(item.mime||'audio/*')+'</p>'
      +       '</div>'
      +     '</div>'
      +     '<audio data-media preload="metadata"' + (src ? ' src="' + escapeHtml(src) + '"' : '') + '></audio>'
      +     renderPlayer()
      +   '</div>'
      +   '<div class="art-spectro-wrap" data-apane="waveform" hidden style="position:relative;">'
      +     '<canvas data-waveform-canvas style="display:block; width:100%; height:100%;"></canvas>'
      +     '<div class="art-waveform-playhead" data-waveform-playhead style="position:absolute; top:0; bottom:0; left:0; width:2px; background:#ff4757; pointer-events:none; transform:translate3d(0px,0px,0px); display:none; z-index:5;"></div>'
      +     '<div class="art-spectro-msg" data-waveform-msg>Click to decode audio and render waveform</div>'
      +   '</div>'
      +   '<div class="art-spectro-wrap" data-apane="spectrogram" hidden>'
      +     '<canvas data-spectro-canvas></canvas>'
      +     '<div class="art-spectro-msg" data-spectro-msg>Click to decode audio and render spectrogram</div>'
      +     '<div class="art-spectro-legend" data-spectro-legend></div>'
      +     '<div class="art-spectro-legend-labels" data-spectro-legend-labels></div>'
      +   '</div>'
      + '</div>'
      + shellFoot('<kbd>Space</kbd> play/pause · <kbd>←</kbd>/<kbd>→</kbd> seek · <kbd>R</kbd> reverse · <kbd>L</kbd> loop')
      + '</div>';
  }
  function renderVideoShell(item){
    var src = item.embedded_data_uri || item.external_path || '';
    return '<div class="art-shell" data-kind="video">'
      + shellHead(item, escapeHtml(item.mime || 'video/*') + ' · ' + humanSize(item.size||0))
      + '<div class="art-shell-body">'
      +   '<div class="art-media">'
      +     '<video data-media class="art-video-frame" playsinline preload="metadata"' + (src ? ' src="' + escapeHtml(src) + '"' : '') + '></video>'
      +     renderPlayer()
      +   '</div>'
      + '</div>'
      + shellFoot('<kbd>Space</kbd> play/pause · <kbd>←</kbd>/<kbd>→</kbd> seek · <kbd>M</kbd> mute')
      + '</div>';
  }
  function renderPlayer(){
    var skipBack = '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M6 4h2v16H6z"/><path d="M20 4v16L9.5 12z"/></svg>';
    var skipFwd = '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M16 4h2v16h-2z"/><path d="M4 4v16l10.5-8z"/></svg>';
    var reverseIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7v6h6"/><path d="M21 17a9 9 0 0 0-9-9 9 9 0 0 0-6 2.3L3 13"/></svg>';
    var loopIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m17 1 4 4-4 4"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><path d="m7 23-4-4 4-4"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/></svg>';
    return '<div class="art-player" role="group" aria-label="Media controls">'
      + '<button type="button" class="pp" data-pp aria-label="Play">'
      +   '<svg class="icon-play" width="18" height="18" viewBox="0 0 24 24" fill="currentColor" style="display:block; margin:auto;"><path d="M8 5v14l11-7z"/></svg>'
      +   '<svg class="icon-pause" width="18" height="18" viewBox="0 0 24 24" fill="currentColor" style="display:none; margin:auto;"><path d="M6 19h4V5H6v14zm8-14v14h4V5h-4z"/></svg>'
      + '</button>'
      + '<button type="button" class="art-ctl" data-seekback aria-label="Back 10 seconds" title="Back 10 seconds">'+skipBack+'</button>'
      + '<button type="button" class="art-ctl" data-seekfwd aria-label="Forward 10 seconds" title="Forward 10 seconds">'+skipFwd+'</button>'
      + '<div class="seek">'
      +   '<input type="range" class="art-range" data-seek min="0" max="1000" value="0" step="1" aria-label="Seek">'
      +   '<div class="row"><span data-cur>0:00</span><span class="art-loopinfo" data-loopinfo></span><span data-dur>0:00</span></div>'
      +   '<div class="art-player-error" data-player-error hidden></div>'
      + '</div>'
      + '<button type="button" class="art-ctl" data-reverse aria-label="Reverse playback" aria-pressed="false" title="Reverse playback (R)">'+reverseIcon+'</button>'
      + '<button type="button" class="art-ctl" data-loop aria-label="Loop" aria-pressed="false" title="Loop (L)">'+loopIcon+'</button>'
      + '<button type="button" class="art-ctl art-ab" data-ab aria-label="A-B loop" aria-pressed="false" title="A-B loop: click once for A, again for B, third click clears">A·B</button>'
      + '<div class="vol">'
      +   '<button type="button" class="art-iconbtn" data-mute aria-label="Mute">'
      +     '<svg class="icon-unmute" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:block; margin:auto;"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14M15.54 8.46a5 5 0 0 1 0 7.07"/></svg>'
      +     '<svg class="icon-mute" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:none; margin:auto;"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/></svg>'
      +   '</button>'
      +   '<input type="range" class="art-range art-vol-range" data-vol min="0" max="100" value="100" aria-label="Volume">'
      + '</div>'
      + '<button type="button" class="art-speed" data-speed title="Playback speed">1×</button>'
      + '</div>';
  }

  function bindMedia(dlg, item, kind){
    var media = dlg.querySelector('[data-media]');
    if(!media) return;
    var pp     = dlg.querySelector('[data-pp]');
    var seek   = dlg.querySelector('[data-seek]');
    var cur    = dlg.querySelector('[data-cur]');
    var dur    = dlg.querySelector('[data-dur]');
    var muteBt = dlg.querySelector('[data-mute]');
    var vol    = dlg.querySelector('[data-vol]');
    var errEl  = dlg.querySelector('[data-player-error]');
    var loopInfo = dlg.querySelector('[data-loopinfo]');
    var audioDecoded = null;

    function fmt(t){
      if(!isFinite(t)) return '0:00';
      var s = Math.max(0, Math.floor(t));
      var m = Math.floor(s/60); s = s%60;
      return m + ':' + (s<10?'0':'') + s;
    }
    function showError(msg){
      if(!errEl) return;
      errEl.hidden = false;
      errEl.textContent = msg;
    }
    function hideError(){ if(errEl){ errEl.hidden = true; errEl.textContent = ''; } }
    function paintRange(input){
      if(!input) return;
      var min = parseFloat(input.min || 0), max = parseFloat(input.max || 100);
      var p = max > min ? ((parseFloat(input.value) - min) / (max - min) * 100) : 0;
      if(p < 0) p = 0; if(p > 100) p = 100;
      input.style.setProperty('--fill', p + '%');
    }
    function isPlaying(){
      return rev.active ? rev.playing : !media.paused;
    }
    function setPP(){
      if(!pp) return;
      var playIcon = pp.querySelector('.icon-play');
      var pauseIcon = pp.querySelector('.icon-pause');
      if(isPlaying()){
        if(playIcon) playIcon.style.display = 'none';
        if(pauseIcon) pauseIcon.style.display = 'block';
      } else {
        if(playIcon) playIcon.style.display = 'block';
        if(pauseIcon) pauseIcon.style.display = 'none';
      }
      pp.setAttribute('aria-label', isPlaying() ? 'Pause' : 'Play');
    }
    function setMuteState(){
      if(!muteBt) return;
      var unmuteIcon = muteBt.querySelector('.icon-unmute');
      var muteIcon = muteBt.querySelector('.icon-mute');
      if(media.muted){
        if(unmuteIcon) unmuteIcon.style.display = 'none';
        if(muteIcon) muteIcon.style.display = 'block';
      } else {
        if(unmuteIcon) unmuteIcon.style.display = 'block';
        if(muteIcon) muteIcon.style.display = 'none';
      }
    }
    function updatePlayhead(){
      var playhead = dlg.querySelector('[data-waveform-playhead]');
      if(playhead && isFinite(media.duration) && media.duration > 0){
        var cvs = dlg.querySelector('[data-waveform-canvas]');
        if(cvs && audioDecoded){
          playhead.style.display = 'block';
          var pct = media.currentTime / media.duration;
          var x = pct * cvs.clientWidth;
          playhead.style.transform = 'translate3d(' + x + 'px,0px,0px)';
        } else {
          playhead.style.display = 'none';
        }
      }
    }
    function updateLoopInfo(){
      if(!loopInfo) return;
      if(abA !== null && abB !== null) loopInfo.textContent = 'A ' + fmt(abA) + ' · B ' + fmt(abB);
      else if(abA !== null) loopInfo.textContent = 'A ' + fmt(abA) + ' · set B…';
      else loopInfo.textContent = '';
    }

    function playNormal(){
      hideError();
      var p = media.play();
      if(p && p.catch) p.catch(function(e){ showError('Playback failed: ' + (e && e.message ? e.message : e)); });
    }
    if(pp) pp.addEventListener('click', function(){
      if(rev.active){ toggleReversePlayback(); return; }
      if(media.paused) playNormal(); else media.pause();
    });

    function seekBy(delta){
      if(rev.active){ seekTo(curPos() + delta); return; }
      if(isFinite(media.duration) && media.duration > 0){
        media.currentTime = Math.min(media.duration, Math.max(0, media.currentTime + delta));
      }
    }
    var seekBackBt = dlg.querySelector('[data-seekback]');
    var seekFwdBt = dlg.querySelector('[data-seekfwd]');
    if(seekBackBt) seekBackBt.addEventListener('click', function(){ seekBy(-10); });
    if(seekFwdBt) seekFwdBt.addEventListener('click', function(){ seekBy(10); });

    if(seek) seek.addEventListener('input', function(){
      paintRange(seek);
      if(rev.active){ seekTo(curPos()); return; }
      if(isFinite(media.duration) && media.duration > 0){
        media.currentTime = (parseInt(seek.value,10)/1000) * media.duration;
      }
    });
    media.addEventListener('timeupdate', function(){
      if(rev.active) return; // reverse engine drives the UI while active
      if(cur) cur.textContent = fmt(media.currentTime);
      if(seek && isFinite(media.duration) && media.duration > 0){
        seek.value = String(Math.round((media.currentTime/media.duration)*1000));
        paintRange(seek);
      }
      if(abB !== null && media.currentTime >= abB){
        media.currentTime = abA;
      }
      updatePlayhead();
    });
    media.addEventListener('loadedmetadata', function(){
      if(dur) dur.textContent = fmt(media.duration);
      paintRange(seek);
    });
    media.addEventListener('durationchange', function(){
      if(dur) dur.textContent = fmt(media.duration);
    });
    media.addEventListener('play',  setPP);
    media.addEventListener('pause', setPP);
    media.addEventListener('ended', setPP);
    media.addEventListener('error', function(){
      showError('Could not load this media (unsupported format or missing embedded data).');
    }, true);

    if(muteBt) muteBt.addEventListener('click', function(){
      media.muted = !media.muted;
      if(rev.gain) rev.gain.gain.value = media.muted ? 0 : media.volume;
      setMuteState();
    });
    if(vol) vol.addEventListener('input', function(){
      paintRange(vol);
      media.volume = parseInt(vol.value,10)/100;
      media.muted = media.volume === 0;
      if(rev.gain) rev.gain.gain.value = media.muted ? 0 : media.volume;
      setMuteState();
    });

    // ── Playback speed cycle ──
    var speedBt = dlg.querySelector('[data-speed]');
    var speeds = [1, 1.25, 1.5, 2, 0.5, 0.75, 0.25];
    var speedIdx = 0;
    if(speedBt){
      speedBt.addEventListener('click', function(){
        speedIdx = (speedIdx + 1) % speeds.length;
        media.playbackRate = speeds[speedIdx];
        speedBt.textContent = speeds[speedIdx] + '×';
        speedBt.classList.toggle('is-active', speeds[speedIdx] !== 1);
      });
    }

    // ── Loop and A-B loop ──
    var loopOn = false, abA = null, abB = null;
    var loopBt = dlg.querySelector('[data-loop]');
    var abBt = dlg.querySelector('[data-ab]');
    if(loopBt) loopBt.addEventListener('click', function(){ toggleLoop(); });
    function toggleLoop(){
      loopOn = !loopOn;
      media.loop = loopOn && abB === null;
      if(loopBt){ loopBt.classList.toggle('is-active', loopOn); loopBt.setAttribute('aria-pressed', String(loopOn)); }
    }
    if(abBt) abBt.addEventListener('click', function(){
      var pos = curPos();
      if(abA === null){ abA = pos; }
      else if(abB === null){
        if(pos > abA + 0.05){ abB = pos; media.loop = false; }
        else { abA = null; }
      } else { abA = null; abB = null; if(loopOn) media.loop = true; }
      if(abBt){ abBt.classList.toggle('is-active', abA !== null); abBt.setAttribute('aria-pressed', String(abA !== null)); }
      updateLoopInfo();
    });

    // ── Reverse playback engine (decoded buffer, samples backwards) ──
    var rev = {active:false, playing:false, ctx:null, gain:null, node:null, buf:null, fidx:0};
    var revBt = dlg.querySelector('[data-reverse]');
    function curPos(){
      if(rev.active && rev.buf) return Math.max(0, rev.fidx / rev.buf.sampleRate);
      return media.currentTime || 0;
    }
    function seekTo(sec){
      if(rev.active && rev.buf){
        rev.fidx = Math.min(rev.buf.length - 1, Math.max(0, sec * rev.buf.sampleRate));
        syncSeekUI(sec);
      } else if(isFinite(media.duration) && media.duration > 0){
        media.currentTime = Math.min(media.duration, Math.max(0, sec));
      }
    }
    function syncSeekUI(sec){
      var total = rev.active && rev.buf ? rev.buf.duration : media.duration;
      if(cur) cur.textContent = fmt(sec);
      if(seek && isFinite(total) && total > 0){
        seek.value = String(Math.round((sec/total)*1000));
        paintRange(seek);
      }
      media.currentTime = sec;
      updatePlayheadUI(sec);
    }
    function updatePlayheadUI(sec){
      var playhead = dlg.querySelector('[data-waveform-playhead]');
      var cvs = dlg.querySelector('[data-waveform-canvas]');
      if(playhead && cvs && audioDecoded && isFinite(sec)){
        var total = rev.buf ? rev.buf.duration : media.duration;
        if(total > 0){
          playhead.style.display = 'block';
          playhead.style.transform = 'translate3d(' + (sec/total*cvs.clientWidth) + 'px,0px,0px)';
          return;
        }
      }
      updatePlayhead();
    }
    function revProcess(e){
      var out = e.outputBuffer;
      var left = out.getChannelData(0);
      var right = out.numberOfChannels > 1 ? out.getChannelData(1) : null;
      for(var i=0;i<left.length;i++){ left[i] = 0; if(right) right[i] = 0; }
      if(!rev.playing || !rev.buf) return;
      var chans = [];
      for(var ch=0; ch<rev.buf.numberOfChannels; ch++) chans[ch] = rev.buf.getChannelData(ch);
      var step = Math.max(0.05, media.playbackRate || 1);
      var pos = rev.fidx / rev.buf.sampleRate;
      if(abA !== null && abB !== null && pos <= abA){
        rev.fidx = abB * rev.buf.sampleRate;
      }
      for(var j=0;j<left.length;j++){
        var idx = Math.floor(rev.fidx);
        if(idx < 0){
          rev.fidx = 0;
          if(loopOn && abA === null){
            rev.fidx = rev.buf.length - 1;
            idx = rev.buf.length - 1;
          } else {
            rev.playing = false;
            setPP();
            syncSeekUI(0);
            return;
          }
        }
        if(idx >= rev.buf.length) idx = rev.buf.length - 1;
        left[j] = chans[0][idx] || 0;
        if(right) right[j] = chans[Math.min(1, chans.length-1)][idx] || 0;
        rev.fidx -= step;
      }
      syncSeekUI(Math.max(0, rev.fidx / rev.buf.sampleRate));
    }
    function ensureReverseGraph(){
      if(rev.ctx) return true;
      try {
        rev.ctx = new (window.AudioContext || window.webkitAudioContext)();
        rev.gain = rev.ctx.createGain();
        rev.gain.gain.value = media.muted ? 0 : media.volume;
        rev.gain.connect(rev.ctx.destination);
        rev.node = rev.ctx.createScriptProcessor(4096, 1, 1);
        rev.node.onaudioprocess = revProcess;
        rev.node.connect(rev.gain);
        return true;
      } catch(e){ return false; }
    }
    function toggleReversePlayback(){
      if(!rev.playing){
        rev.playing = true;
        if(rev.ctx && rev.ctx.state === 'suspended') rev.ctx.resume();
      } else {
        rev.playing = false;
      }
      setPP();
    }
    function setReverseMode(on){
      if(on){
        ensureDecoded(function(buf){
          if(!ensureReverseGraph()){ showError('Web Audio is not available for reverse playback.'); return; }
          media.pause();
          rev.buf = buf;
          var startSec = isFinite(media.duration) && media.duration > 0 ? media.currentTime : buf.duration;
          rev.fidx = Math.min(buf.length - 1, Math.max(0, startSec * buf.sampleRate));
          rev.active = true;
          if(rev.ctx.state === 'suspended') rev.ctx.resume();
          rev.playing = true;
          if(revBt){ revBt.classList.add('is-active'); revBt.setAttribute('aria-pressed', 'true'); }
          syncSeekUI(curPos());
          setPP();
        });
      } else {
        var pos = curPos();
        rev.active = false;
        rev.playing = false;
        rev.fidx = 0;
        if(revBt){ revBt.classList.remove('is-active'); revBt.setAttribute('aria-pressed', 'false'); }
        if(isFinite(media.duration) && media.duration > 0) media.currentTime = Math.min(media.duration, Math.max(0, pos));
        if(cur) cur.textContent = fmt(pos);
        setPP();
      }
    }
    if(revBt) revBt.addEventListener('click', function(){
      setReverseMode(!rev.active);
    });

    dlg.addEventListener('keydown', function(e){
      if(e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA')) return;
      if(e.key === ' '){ e.preventDefault(); if(rev.active) toggleReversePlayback(); else if(media.paused) playNormal(); else media.pause(); }
      else if(e.key === 'ArrowLeft')  { e.preventDefault(); seekBy(-5); }
      else if(e.key === 'ArrowRight') { e.preventDefault(); seekBy(5); }
      else if(e.key === 'm' || e.key === 'M'){ media.muted = !media.muted; if(rev.gain) rev.gain.gain.value = media.muted ? 0 : media.volume; setMuteState(); }
      else if(e.key === 'r' || e.key === 'R'){ setReverseMode(!rev.active); }
      else if(e.key === 'l' || e.key === 'L'){ toggleLoop(); }
    });

    var cvs = dlg.querySelector('[data-waveform-canvas]');
    if(cvs){
      cvs.style.cursor = 'pointer';
      cvs.addEventListener('click', function(e){
        if(!audioDecoded || !isFinite(media.duration) || media.duration <= 0) return;
        var rect = cvs.getBoundingClientRect();
        var pct = (e.clientX - rect.left) / rect.width;
        seekTo(pct * media.duration);
      });
    }

    setPP();
    setMuteState();
    paintRange(seek);
    paintRange(vol);
    var exp = dlg.querySelector('[data-export]');
    if(exp) exp.addEventListener('click', function(){ requestExport(item); });

    dlg.addEventListener('art-media-cleanup', function(){
      rev.playing = false;
      try {
        if(rev.node) rev.node.disconnect();
        if(rev.gain) rev.gain.disconnect();
        if(rev.ctx) rev.ctx.close();
      } catch(_){}
      rev.ctx = null; rev.node = null; rev.gain = null;
    });

    dlg.querySelectorAll('[data-atab]').forEach(function(tab){
      tab.addEventListener('click', function(){
        var name = tab.getAttribute('data-atab');
        dlg.querySelectorAll('[data-atab]').forEach(function(t){ t.classList.toggle('is-active', t.getAttribute('data-atab')===name); });
        dlg.querySelectorAll('[data-apane]').forEach(function(p){ p.hidden = p.getAttribute('data-apane')!==name; });
        if((name==='waveform'||name==='spectrogram') && !audioDecoded){
          decodeAndRender();
        }
      });
    });
    var wfMsg = dlg.querySelector('[data-waveform-msg]');
    var spMsg = dlg.querySelector('[data-spectro-msg]');
    if(wfMsg) wfMsg.style.cursor='pointer';
    if(spMsg) spMsg.style.cursor='pointer';
    if(wfMsg) wfMsg.addEventListener('click', function(){ decodeAndRender(); });
    if(spMsg) spMsg.addEventListener('click', function(){ decodeAndRender(); });

    function ensureDecoded(cb){
      if(audioDecoded){ cb(audioDecoded); return; }
      decodeAudio(function(decoded){
        audioDecoded = decoded;
        cb(decoded);
      }, function(err){
        showError('Could not decode audio: ' + err);
      });
    }
    function decodeAudio(onOk, onErr){
      var src = item.embedded_data_uri || item.external_path;
      if(!src){ onErr('no media source'); return; }
      var actx = null;
      try { actx = new (window.AudioContext || window.webkitAudioContext)(); }
      catch(e){ onErr(e); return; }
      function done(buf){ try { actx.close(); } catch(_){} onOk(buf); }
      function fail(e){ try { actx.close(); } catch(_){} onErr(e); }
      if(src.indexOf('data:')===0){
        try {
          var parts = src.split(',');
          var raw = atob(parts[1]||parts[0]);
          var buf = new ArrayBuffer(raw.length);
          var view = new Uint8Array(buf);
          for(var i=0;i<raw.length;i++) view[i]=raw.charCodeAt(i);
          actx.decodeAudioData(buf, done, fail);
        } catch(e){ fail(e); }
      } else {
        fetch(src).then(function(r){ return r.arrayBuffer(); }).then(function(buf){
          actx.decodeAudioData(buf, done, fail);
        }).catch(fail);
      }
    }
    function decodeAndRender(){
      if(audioDecoded) return;
      if(wfMsg) wfMsg.textContent = 'Decoding audio...';
      if(spMsg) spMsg.textContent = 'Decoding audio...';
      decodeAudio(function(decoded){
        audioDecoded = decoded;
        renderWaveform(decoded);
        renderSpectrogram(decoded);
      }, function(err){
        if(wfMsg) wfMsg.textContent = 'Failed to decode: '+err;
        if(spMsg) spMsg.textContent = 'Failed to decode: '+err;
      });
    }

    function renderWaveform(decoded){
      var cvs = dlg.querySelector('[data-waveform-canvas]');
      if(!cvs) return;
      if(wfMsg) wfMsg.style.display='none';
      var wc = cvs.getContext('2d');
      var samples = decoded.getChannelData(0);
      var W = Math.min(4096, cvs.parentElement.clientWidth*2||2048);
      var H = Math.min(512, cvs.parentElement.clientHeight*2||400);
      cvs.width = W; cvs.height = H;
      wc.fillStyle = '#0a0e15';
      wc.fillRect(0,0,W,H);
      wc.strokeStyle = 'rgba(126,182,255,.15)';
      wc.beginPath(); wc.moveTo(0,H/2); wc.lineTo(W,H/2); wc.stroke();
      var step = Math.max(1, Math.floor(samples.length / W));
      wc.strokeStyle = '#7eb6ff';
      wc.lineWidth = 1;
      wc.beginPath();
      for(var x=0;x<W;x++){
        var si = Math.floor(x * samples.length / W);
        var mn=1, mx=-1;
        for(var j=0;j<step&&si+j<samples.length;j++){
          var v=samples[si+j];
          if(v<mn)mn=v; if(v>mx)mx=v;
        }
        var y1 = (1-mx)/2*H, y2 = (1-mn)/2*H;
        wc.moveTo(x,y1); wc.lineTo(x,y2);
      }
      wc.stroke();
      wc.strokeStyle = 'rgba(255,208,102,.4)';
      wc.lineWidth = 1;
      wc.beginPath();
      var blockSize = Math.max(1, Math.floor(samples.length / W));
      for(var x=0;x<W;x++){
        var si = x * blockSize;
        var sum = 0;
        for(var j=0;j<blockSize&&si+j<samples.length;j++) sum+=samples[si+j]*samples[si+j];
        var rms = Math.sqrt(sum/blockSize);
        wc.moveTo(x, H/2 - rms*H/2); wc.lineTo(x, H/2 + rms*H/2);
      }
      wc.stroke();
    }

    function renderSpectrogram(decoded){
      var cvs = dlg.querySelector('[data-spectro-canvas]');
      if(!cvs) return;
      if(spMsg) spMsg.style.display='none';
      var sc = cvs.getContext('2d');
      var samples = decoded.getChannelData(0);
      var sr = decoded.sampleRate;
      var fftSize = 2048;
      var hop = 512;
      var cols = Math.floor((samples.length - fftSize) / hop);
      if(cols<1) return;
      var freqBins = fftSize/2;
      var W = Math.min(cols, 4096);
      var H = Math.min(freqBins, 512);
      cvs.width = W; cvs.height = H;
      var imgData = sc.createImageData(W, H);
      var d = imgData.data;
      var win = new Float32Array(fftSize);
      for(var i=0;i<fftSize;i++) win[i]=0.5*(1-Math.cos(2*Math.PI*i/(fftSize-1)));
      function fft(re, im){
        var n=re.length;
        for(var i=1,j=0;i<n;i++){
          var bit=n>>1;
          for(;j&bit;bit>>=1) j^=bit;
          j^=bit;
          if(i<j){var t=re[i];re[i]=re[j];re[j]=t;t=im[i];im[i]=im[j];im[j]=t;}
        }
        for(var len=2;len<=n;len*=2){
          var ang=2*Math.PI/len;
          var wRe=Math.cos(ang),wIm=-Math.sin(ang);
          for(var i=0;i<n;i+=len){
            var curRe=1,curIm=0;
            for(var j=0;j<len/2;j++){
              var uRe=re[i+j],uIm=im[i+j];
              var vRe=re[i+j+len/2]*curRe-im[i+j+len/2]*curIm;
              var vIm=re[i+j+len/2]*curIm+im[i+j+len/2]*curRe;
              re[i+j]=uRe+vRe; im[i+j]=uIm+vIm;
              var tmpR=curRe*wRe-curIm*wIm;
              curIm=curRe*wIm+curIm*wRe; curRe=tmpR;
            }
          }
        }
      }
      function spectroColor(val){
        var t=Math.max(0,Math.min(1,val));
        var r,g,b;
        if(t<0.25){r=0;g=0;b=t*4;}
        else if(t<0.5){r=0;g=(t-0.25)*4;b=1;}
        else if(t<0.75){r=(t-0.5)*4;g=1;b=1-(t-0.5)*4;}
        else{r=1;g=1;b=(t-0.75)*4;}
        return [Math.round(r*255),Math.round(g*255),Math.round(b*255)];
      }
      var re = new Float32Array(fftSize);
      var im = new Float32Array(fftSize);
      var colStep = Math.max(1, cols/W);
      var maxMag = 0;
      var mags = new Float32Array(W * freqBins);
      for(var col=0;col<W;col++){
        var off = Math.floor(col * colStep) * hop;
        for(var i=0;i<fftSize;i++){re[i]=(off+i<samples.length?samples[off+i]:0)*win[i];im[i]=0;}
        fft(re, im);
        for(var i=0;i<freqBins;i++){
          var mag = Math.sqrt(re[i]*re[i]+im[i]*im[i]);
          mags[col*freqBins+i]=mag;
          if(mag>maxMag)maxMag=mag;
        }
      }
      var ref = maxMag > 0 ? maxMag : 1;
      for(var col=0;col<W;col++){
        for(var row=0;row<H;row++){
          var fi = Math.floor(row * freqBins / H);
          var mag = mags[col*freqBins+fi];
          var db = 20*Math.log10(mag/ref+1e-10);
          var norm = Math.max(0, Math.min(1, (db+80)/80));
          var c = spectroColor(norm);
          var px = ((H-1-row)*W+col)*4;
          d[px]=c[0]; d[px+1]=c[1]; d[px+2]=c[2]; d[px+3]=255;
        }
      }
      sc.putImageData(imgData, 0, 0);
      var leg = dlg.querySelector('[data-spectro-legend]');
      if(leg) leg.style.background='linear-gradient(to bottom,#fff,#ff0,#0ff,#00f,#000)';
      var labels = dlg.querySelector('[data-spectro-legend-labels]');
      if(labels){
        var nyq = sr/2;
        labels.innerHTML = '<span>'+Math.round(nyq)+'Hz</span><span>'+Math.round(nyq*0.75)+'Hz</span><span>'+Math.round(nyq*0.5)+'Hz</span><span>'+Math.round(nyq*0.25)+'Hz</span><span>0Hz</span>';
      }
    }
  }
