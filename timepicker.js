/* =========================================================
   בורר שעה בפורמט 24 שעות (00:00-23:59) עם שעון עגול בסגנון אנדרואיד.
   מחליף את שדה השעה המקורי של הדפדפן (input type="time"), שמציג AM/PM לפי שפת המערכת ואין דרך
   להכריח בו תצוגה של 24 שעות. שדה שמסומן ב-class="clock24" הוא קלט טקסט לקריאה בלבד שמציג HH:MM;
   לחיצה עליו פותחת את השעון: בוחרים שעה (טבעת חיצונית 1-12, פנימית 13-23 ו-00), ומיד אחר כך דקות
   (אפשר לגרור לכל דקה). ה-value של השדה תמיד "HH:MM" (או ריק), ומתעדכן עם אירועי input/change - כך
   שכל הקוד הקיים שקורא/כותב value ומאזין ל-change ממשיך לעבוד בלי שינוי.
   שימוש: <input type="text" class="clock24" readonly> (נטען בכל עמוד שמשתמש בו).
========================================================= */
(function () {
  'use strict';
  if (window.ClockPicker) return;

  const CSS = `
  .clock24 { cursor: pointer; direction: ltr; text-align: center; caret-color: transparent; }
  .clock24:focus { outline: 2px solid #0284c7; outline-offset: -2px; }
  .cp24-overlay { position: fixed; top: 0; left: 0; right: 0; bottom: 0; z-index: 100000; background: rgba(15, 23, 42, 0.45); display: flex; align-items: center; justify-content: center; font-family: 'Assistant', sans-serif; }
  .cp24-dialog { width: 296px; background: #fff; border-radius: 18px; box-shadow: 0 12px 40px rgba(0,0,0,0.35); padding: 18px 16px 12px; direction: rtl; user-select: none; -webkit-user-select: none; }
  .cp24-title { font-size: 12px; font-weight: 800; color: #475569; letter-spacing: .5px; margin-bottom: 8px; }
  .cp24-display { display: flex; justify-content: center; align-items: center; gap: 6px; direction: ltr; margin-bottom: 14px; }
  .cp24-seg { font-size: 44px; font-weight: 800; line-height: 1; padding: 6px 12px; border-radius: 10px; background: #e2e8f0; color: #334155; cursor: pointer; min-width: 70px; text-align: center; border: none; font-family: inherit; }
  .cp24-seg.active { background: #bae6fd; color: #075985; }
  .cp24-colon { font-size: 40px; font-weight: 800; color: #334155; }
  .cp24-face { display: block; margin: 0 auto; touch-action: none; cursor: pointer; }
  .cp24-face text { font-family: 'Assistant', sans-serif; font-size: 15px; font-weight: 700; fill: #1e293b; pointer-events: none; text-anchor: middle; dominant-baseline: central; }
  .cp24-face text.inner { font-size: 12.5px; fill: #475569; }
  .cp24-face text.sel { fill: #fff; }
  .cp24-actions { display: flex; align-items: center; gap: 8px; margin-top: 10px; direction: rtl; }
  .cp24-actions .spacer { flex: 1; }
  .cp24-btn { border: none; background: transparent; color: #0369a1; font-weight: 800; font-size: 14px; padding: 8px 12px; border-radius: 8px; cursor: pointer; font-family: inherit; }
  .cp24-btn:hover { background: #e0f2fe; }
  .cp24-btn.ok { background: #0284c7; color: #fff; }
  .cp24-btn.ok:hover { background: #0369a1; }
  .cp24-btn.clear { color: #b91c1c; }
  .cp24-btn.clear:hover { background: #fee2e2; }
  `;

  const NS = 'http://www.w3.org/2000/svg';
  const SIZE = 248, C = SIZE / 2, R_OUT = 98, R_IN = 62, R_TIP = 20;
  const pad = (n) => String(n).padStart(2, '0');

  let st = null;   // { input, h, m, mode }

  function el(tag, attrs, text) {
    const e = document.createElementNS(NS, tag);
    Object.keys(attrs || {}).forEach(k => e.setAttribute(k, attrs[k]));
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function parse(v) {
    const m = /^([01]?\d|2[0-3]):([0-5]\d)$/.exec(String(v || '').trim());
    return m ? { h: +m[1], m: +m[2] } : null;
  }

  function isLocked(input) {
    return input.disabled || document.body.classList.contains('readonly-mode');
  }

  /** מיקום (x,y) על השעון לפי זווית (0 = למעלה, עם כיוון השעון) ורדיוס. */
  function pos(angleDeg, r) {
    const a = (angleDeg - 90) * Math.PI / 180;
    return { x: C + r * Math.cos(a), y: C + r * Math.sin(a) };
  }

  /** שעה -> {angle, r}: 1-12 בטבעת החיצונית (12 למעלה), 13-23 ו-00 בפנימית (00 למעלה). */
  function hourGeom(h) {
    if (h >= 1 && h <= 12) return { angle: (h % 12) * 30, r: R_OUT };
    return { angle: (h % 12) * 30, r: R_IN };       // 13..23 -> 1..11 ; 0 -> 12 position (top)
  }

  function render() {
    const d = document.querySelector('.cp24-dialog');
    if (!d) return;
    d.querySelector('.cp24-seg-h').textContent = pad(st.h);
    d.querySelector('.cp24-seg-m').textContent = pad(st.m);
    d.querySelector('.cp24-seg-h').classList.toggle('active', st.mode === 'h');
    d.querySelector('.cp24-seg-m').classList.toggle('active', st.mode === 'm');

    const svg = d.querySelector('.cp24-face');
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    svg.appendChild(el('circle', { cx: C, cy: C, r: C - 2, fill: '#f1f5f9' }));

    // יד + עיגול הבחירה
    let tip;
    if (st.mode === 'h') { const g = hourGeom(st.h); tip = pos(g.angle, g.r); }
    else { tip = pos(st.m * 6, R_OUT); }
    svg.appendChild(el('line', { x1: C, y1: C, x2: tip.x, y2: tip.y, stroke: '#0284c7', 'stroke-width': 2 }));
    svg.appendChild(el('circle', { cx: C, cy: C, r: 4, fill: '#0284c7' }));
    svg.appendChild(el('circle', { cx: tip.x, cy: tip.y, r: R_TIP, fill: '#0284c7' }));
    if (st.mode === 'm' && st.m % 5 !== 0) svg.appendChild(el('circle', { cx: tip.x, cy: tip.y, r: 3, fill: '#fff' }));

    if (st.mode === 'h') {
      for (let h = 1; h <= 12; h++) {
        const p = pos((h % 12) * 30, R_OUT);
        svg.appendChild(el('text', { x: p.x, y: p.y, class: st.h === h ? 'sel' : '' }, pad(h)));
      }
      for (let h = 13; h <= 24; h++) {
        const hh = h % 24, p = pos((h % 12) * 30, R_IN);
        svg.appendChild(el('text', { x: p.x, y: p.y, class: 'inner' + (st.h === hh ? ' sel' : '') }, pad(hh)));
      }
    } else {
      for (let m = 0; m < 60; m += 5) {
        const p = pos(m * 6, R_OUT);
        svg.appendChild(el('text', { x: p.x, y: p.y, class: st.m === m ? 'sel' : '' }, pad(m)));
      }
    }
  }

  /** מעדכן שעה/דקות לפי מיקום מצביע על הפנים של השעון. */
  function pick(clientX, clientY, final) {
    const svg = document.querySelector('.cp24-face');
    const rect = svg.getBoundingClientRect();
    const scale = SIZE / rect.width;
    const x = (clientX - rect.left) * scale - C, y = (clientY - rect.top) * scale - C;
    let ang = Math.atan2(y, x) * 180 / Math.PI + 90;
    if (ang < 0) ang += 360;
    const dist = Math.sqrt(x * x + y * y);
    if (st.mode === 'h') {
      const k = Math.round(ang / 30) % 12;
      const inner = dist < (R_OUT + R_IN) / 2;
      st.h = inner ? (k === 0 ? 0 : 12 + k) : (k === 0 ? 12 : k);
      render();
      if (final) { st.mode = 'm'; render(); }
    } else {
      st.m = Math.round(ang / 6) % 60;
      render();
    }
  }

  function close(apply) {
    const ov = document.querySelector('.cp24-overlay');
    if (ov) ov.remove();
    document.removeEventListener('keydown', onKey, true);
    if (!st) return;
    const input = st.input;
    if (apply === 'ok' || apply === 'clear') {
      const next = apply === 'clear' ? '' : `${pad(st.h)}:${pad(st.m)}`;
      if (input.value !== next) {
        input.value = next;
        input.dispatchEvent(new Event('input', { bubbles: true }));
        input.dispatchEvent(new Event('change', { bubbles: true }));
      }
    }
    st = null;
    try { input.focus({ preventScroll: true }); } catch (e) { /* ignore */ }
  }

  function onKey(e) {
    if (!st) return;
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close('cancel'); }
    else if (e.key === 'Enter') {
      // Enter על כפתור (ביטול/נקה/אישור/שעה-דקות) מפעיל את הכפתור עצמו - לא מאשר את השעה
      if (e.target && e.target.closest && e.target.closest('.cp24-dialog button')) return;
      e.preventDefault(); e.stopPropagation(); close('ok');
    }
  }

  function open(input) {
    if (!input || isLocked(input)) return;
    if (st) close('cancel');
    const cur = parse(input.value) || (() => { const n = new Date(); const total = n.getHours() * 60 + Math.round(n.getMinutes() / 5) * 5; return { h: Math.floor(total / 60) % 24, m: total % 60 }; })();
    st = { input, h: cur.h, m: cur.m, mode: 'h' };

    const ov = document.createElement('div');
    ov.className = 'cp24-overlay';
    ov.innerHTML = `
      <div class="cp24-dialog" role="dialog" aria-label="בחירת שעה">
        <div class="cp24-title">בחירת שעה</div>
        <div class="cp24-display">
          <button type="button" class="cp24-seg cp24-seg-h"></button>
          <span class="cp24-colon">:</span>
          <button type="button" class="cp24-seg cp24-seg-m"></button>
        </div>
        <svg class="cp24-face" width="${SIZE}" height="${SIZE}" viewBox="0 0 ${SIZE} ${SIZE}"></svg>
        <div class="cp24-actions">
          <button type="button" class="cp24-btn clear">נקה</button>
          <span class="spacer"></span>
          <button type="button" class="cp24-btn cancel">ביטול</button>
          <button type="button" class="cp24-btn ok">אישור</button>
        </div>
      </div>`;
    document.body.appendChild(ov);

    ov.addEventListener('mousedown', (e) => { if (e.target === ov) close('cancel'); });
    ov.querySelector('.cp24-seg-h').addEventListener('click', () => { st.mode = 'h'; render(); });
    ov.querySelector('.cp24-seg-m').addEventListener('click', () => { st.mode = 'm'; render(); });
    ov.querySelector('.cancel').addEventListener('click', () => close('cancel'));
    ov.querySelector('.ok').addEventListener('click', () => close('ok'));
    ov.querySelector('.clear').addEventListener('click', () => close('clear'));

    const face = ov.querySelector('.cp24-face');
    let dragging = false;
    face.addEventListener('pointerdown', (e) => { dragging = true; try { face.setPointerCapture(e.pointerId); } catch (err) { /* ignore */ } pick(e.clientX, e.clientY, false); });
    face.addEventListener('pointermove', (e) => { if (dragging) pick(e.clientX, e.clientY, false); });
    face.addEventListener('pointerup', (e) => { if (!dragging) return; dragging = false; pick(e.clientX, e.clientY, true); });
    face.addEventListener('pointercancel', () => { dragging = false; });

    document.addEventListener('keydown', onKey, true);
    render();
  }

  // פתיחה בלחיצה (והקלדת Enter/רווח כשהשדה ממוקד) - האצלה על המסמך, כך שגם שדות שנוצרים דינמית עובדים
  document.addEventListener('click', (e) => {
    const input = e.target.closest ? e.target.closest('input.clock24') : null;
    if (input) { e.preventDefault(); open(input); }
  });
  document.addEventListener('keydown', (e) => {
    if (st) return;
    const input = e.target && e.target.classList && e.target.classList.contains('clock24') ? e.target : null;
    if (input && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); open(input); }
  });

  const style = document.createElement('style');
  style.textContent = CSS;
  document.head.appendChild(style);

  window.ClockPicker = { open, parse };
})();
