/* Console d'observation ServicePartage. Tous les essais utilisent le serveur courant (same-origin). */
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const config = $('monitor-config');
  const base = config ? {csrf: config.dataset.csrf, mode: config.dataset.mode} : {csrf:'',mode:'vulnerable'};
  const el = {fails:$('count-fails'), locks:$('count-locks'), success:$('count-success'), denied:$('count-denied'),
              accounts:$('accounts'), events:$('events'), progress:$('demo-progress'), go:$('demo-start')};
  const escapeHtml = s => String(s ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  function renderEvent(r) {
    const success = r.outcome === 'success';
    return `<div class="event"><span class="eventdot ${success ? 'good' : 'bad'}"></span>`+
      `<div><strong>${escapeHtml(r.event_type)}</strong><span class="eventmeta">${escapeHtml(r.username || 'inconnu')} · ${escapeHtml(r.created_at)}</span>`+
      `<div class="eventdesc">${escapeHtml(r.detail)}</div></div>`+
      `<span class="pill ${success ? 'ok' : 'bad'}">${escapeHtml(r.outcome)}</span></div>`;
  }
  async function refresh(){
    try {
      const res = await fetch('/api/monitor', {cache:'no-store'});
      if (!res.ok) throw new Error('HTTP '+res.status);
      const data = await res.json(), c = data.counts || {};
      el.fails.textContent = c.login_failed || 0;
      el.locks.textContent = c.login_blocked || 0;
      el.success.textContent = c.login_success || 0;
      el.denied.textContent = c.access_denied || 0;
      el.events.innerHTML = data.events.length ? data.events.map(renderEvent).join('') : '<p class="muted">Aucun événement pour le moment.</p>';
      el.accounts.innerHTML = data.states.length ? data.states.map(a => `<div class="accountstate"><strong>${escapeHtml(a.username)}</strong>`+
        `<span class="pill ${a.locked_seconds ? 'bad' : 'ok'}">${a.locked_seconds ? 'Verrouillé ('+a.locked_seconds+' s)' : 'Actif'}</span>`+
        `<small>${a.failed_attempts} échec(s) comptabilisé(s)</small></div>`).join('') : 'Aucun compte créé.';
    } catch (err) { el.progress.textContent = 'Erreur de synchronisation : '+err.message; }
  }
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  async function attempt(username, password) {
    const data = new URLSearchParams({username, password, csrf_token:base.csrf});
    const response = await fetch('/login', {method:'POST',credentials:'same-origin',headers:{'Accept':'application/json'},body:data});
    let body = {};
    try { body = await response.json(); } catch (_) {}
    return {status:response.status, message:body.message || body.error || 'Réponse du serveur'};
  }
  $('demo-start').addEventListener('click', async () => {
    const username = $('demo-username').value.trim(), password = $('demo-password').value;
    if (!username || !password) { el.progress.textContent='Renseigne un utilisateur et son mot de passe fictif.'; return; }
    if (!window.confirm('Lancer 5 tentatives incorrectes puis une correcte sur localhost ?')) return;
    el.go.disabled=true;
    el.progress.textContent='Démarrage du test…';
    const wrong = '__MAUVAIS_MOT_DE_PASSE_DS__' + Date.now();
    try {
      for (let i=1;i<=6;i++) {
        const result = await attempt(username, i<=5 ? wrong : password);
        const text = `${i}. ${i<=5?'Mot de passe erroné':'Mot de passe correct'} → HTTP ${result.status} : ${result.message}`;
        const line=document.createElement('div');
        line.textContent=text;
        line.className='attempt-line '+(result.status===429?'blocked':result.status===200?'accepted':'refused');
        if (i===1) el.progress.replaceChildren();
        el.progress.appendChild(line);
        await refresh();
        await sleep(450);
      }
    } catch(e) {
      const line = document.createElement('div'); line.textContent='Erreur: '+e.message; el.progress.appendChild(line);
    } finally {el.go.disabled=false; await refresh();}
  });
  $('demo-reset').addEventListener('click', () => {el.progress.textContent='Prêt pour le test.';});
  refresh();
  setInterval(refresh,1000);
})();
