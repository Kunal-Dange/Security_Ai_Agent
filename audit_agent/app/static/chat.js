// "Ask AI" assistant: a floating panel that sends questions about an audit to POST /api/chat.
// On a report page the audit is fixed (data-audit-id on the script tag); on the dashboard the
// user picks a completed audit. The conversation lives in sessionStorage, per audit.
(function () {
  const script = document.currentScript;
  const fixedAudit = script && script.dataset.auditId;
  const SUGGESTIONS = [
    'What should I fix first?',
    'Explain the most severe failed check and how to fix it.',
    'Give me AWS CLI commands to fix the critical findings.',
    'Why are some checks UNKNOWN and how do I collect them?',
  ];
  let auditId = fixedAudit || '';
  let history = [];
  let busy = false;

  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const key = () => 'ai-chat:' + (auditId || 'general');
  const load = () => { try { history = JSON.parse(sessionStorage.getItem(key()) || '[]'); } catch (e) { history = []; } };
  const save = () => sessionStorage.setItem(key(), JSON.stringify(history.slice(-40)));

  // Minimal, safe formatting: ``` code fences, `inline code` and **bold**. Text only, never innerHTML.
  function renderText(container, text) {
    text.split(/```[a-zA-Z0-9_-]*\n?/).forEach((part, i) => {
      if (i % 2 === 1) { container.append(el('pre', 'chat-code', part.replace(/\n$/, ''))); return; }
      if (!part.trim()) return;
      const p = el('div', 'chat-text');
      part.split(/(`[^`\n]+`|\*\*[^*\n]+\*\*)/).forEach(tok => {
        if (/^`[^`]+`$/.test(tok)) p.append(el('code', null, tok.slice(1, -1)));
        else if (/^\*\*[^*]+\*\*$/.test(tok)) p.append(el('strong', null, tok.slice(2, -2)));
        else if (tok) p.append(document.createTextNode(tok));
      });
      container.append(p);
    });
  }

  const toggle = el('button', 'chat-toggle', 'Ask AI');
  toggle.type = 'button';
  toggle.setAttribute('aria-expanded', 'false');
  const panel = el('section', 'chat-panel');
  panel.hidden = true;
  panel.setAttribute('aria-label', 'Ask the AI about this audit');

  const head = el('div', 'chat-head');
  const titleBox = el('div');
  titleBox.append(el('strong', null, 'Ask the AI'), el('small', null, 'Answers come from the audit findings. The AI cannot change your AWS account.'));
  const clear = el('button', 'chat-link', 'Clear'); clear.type = 'button';
  const close = el('button', 'chat-link', 'Close'); close.type = 'button';
  const headButtons = el('div'); headButtons.append(clear, close);
  head.append(titleBox, headButtons);

  const picker = el('select', 'chat-audit');
  picker.setAttribute('aria-label', 'Audit to discuss');
  const log = el('div', 'chat-log'); log.setAttribute('aria-live', 'polite');
  const chips = el('div', 'chat-chips');
  const form = el('form', 'chat-form');
  const input = el('textarea'); input.rows = 2; input.maxLength = 8000;
  input.placeholder = 'Ask about a finding, priority or fix…';
  const send = el('button', null, 'Send'); send.type = 'submit';
  form.append(input, send);
  panel.append(head);
  if (!fixedAudit) panel.append(picker);
  panel.append(log, chips, form);
  document.body.append(toggle, panel);

  function message(role, text) {
    const item = el('div', 'chat-msg ' + role);
    if (role === 'assistant') renderText(item, text); else item.textContent = text;
    log.append(item); log.scrollTop = log.scrollHeight;
    return item;
  }
  function draw() {
    log.replaceChildren(); chips.replaceChildren();
    if (!history.length) {
      log.append(el('p', 'chat-empty', auditId ? 'Ask anything about this audit: what to fix first, what a finding means, or how to remediate it.'
        : 'No audit selected: the AI answers general AWS security questions. Select an audit for advice about your account.'));
      SUGGESTIONS.forEach(s => { const b = el('button', 'chat-chip', s); b.type = 'button'; b.onclick = () => ask(s); chips.append(b); });
    }
    history.forEach(m => message(m.role, m.content));
  }

  async function ask(text) {
    text = (text || '').trim();
    if (!text || busy) return;
    busy = true; send.disabled = true; input.value = ''; chips.replaceChildren();
    if (!history.length) log.replaceChildren();
    history.push({ role: 'user', content: text }); save(); message('user', text);
    const pending = message('assistant pending', 'Thinking… (a local model can take a few minutes)');
    try {
      const r = await fetch('/api/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ audit_id: auditId || null, messages: history.slice(-40) }) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.detail ? (typeof d.detail === 'string' ? d.detail : 'Invalid request.') : 'Request failed (' + r.status + ').');
      pending.remove();
      history.push({ role: 'assistant', content: d.answer }); save(); message('assistant', d.answer);
    } catch (e) {
      pending.remove();
      history.pop(); save();  // drop the unanswered question so it can be asked again
      message('error', 'Could not get an answer: ' + e.message);
      input.value = text;
    } finally { busy = false; send.disabled = false; input.focus(); }
  }

  async function loadAudits() {
    try {
      const r = await fetch('/api/audits'); const list = await r.json();
      picker.replaceChildren(el('option', null, 'No audit: general AWS security questions'));
      picker.options[0].value = '';
      list.filter(a => a.status === 'COMPLETED').forEach(a => {
        const o = el('option', null, a.audit_id + (a.created_at ? ' · ' + a.created_at.slice(0, 16).replace('T', ' ') : ''));
        o.value = a.audit_id; picker.append(o);
      });
      if (picker.options.length > 1 && !auditId) { auditId = picker.options[1].value; }
      picker.value = auditId;
    } catch (e) { /* the picker keeps the general option */ }
    load(); draw();
  }

  picker.onchange = () => { auditId = picker.value; load(); draw(); };
  form.onsubmit = e => { e.preventDefault(); ask(input.value); };
  input.onkeydown = e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); ask(input.value); } };
  clear.onclick = () => { history = []; save(); draw(); };
  const setOpen = open => { panel.hidden = !open; toggle.setAttribute('aria-expanded', String(open)); if (open) input.focus(); };
  toggle.onclick = () => setOpen(panel.hidden);
  close.onclick = () => setOpen(false);

  if (fixedAudit) { load(); draw(); } else { loadAudits(); }
})();
