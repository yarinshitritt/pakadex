/* =========================================================
   SHAREPOINTSERVICE.JS - שכבת ניהול הנתונים והסנכרון של PAKADEX
   ========================================================= */

const DataService = {
  // חסימה זמנית (לא לצמיתות!) של ניסיונות SharePoint אחרי 401 - שומרת חותמת זמן שעד אליה
  // נופלים בשקט ל-localStorage, ולא דגל בוליאני קבוע. 401 יכול לקרות מסיבה חולפת (חידוש
  // טוקן, הפרעת רשת רגעית) - דגל קבוע היה משתיק את הסנכרון (גם קריאה וגם כתיבה!) לגמרי
  // עד רענון ידני של הדף, בלי שהמשתמש בהכרח שם לב שזה קרה (אפיון QA: "האתר יעבוד מושלם").
  _sharePointDisabledUntil: 0,
  SP_DISABLE_COOLDOWN_MS: 60000,
  _isSharePointDisabled() {
    return Date.now() < this._sharePointDisabledUntil;
  },
  _disableSharePointTemporarily() {
    this._sharePointDisabledUntil = Date.now() + this.SP_DISABLE_COOLDOWN_MS;
  },

  // --- מנגנון סנכרון היברידי (אפיון חלק 2) ---
  _syncQueue: {},                       // מפתח -> נתונים שממתינים לסנכרון לשרת
  // מפתח -> נתונים שנשמרו עכשיו מקומית והשמירה לשרת עדיין "באוויר". קריאה של אותו מפתח באותו רגע חייבת
  // להחזיר את הערך החדש (ולא את הערך הישן מהשרת, שעוד לא התעדכן) - אחרת רענון מיד אחרי שינוי דורס את
  // השינוי בגרסה ישנה (זה מה שגרם ל"החצים לא עובדים / לוקח זמן להתעדכן" מול SharePoint איטי).
  _inflight: {},
  // כתיבות לאותו מפתח לא רצות במקביל: בזמן שכתיבה אחת באוויר, כתיבות נוספות מתמזגות לאחת אחרונה בלבד ("העדכנית
  // מנצחת") ונשלחות אחריה. בלי זה POST ישן יכול היה להסתיים אחרי POST חדש ולהשאיר בשרת גרסה ישנה (כל הקשה
  // בטבלה שולחת את כל הטבלה), וכל הקשה הייתה שולחת בקשה נפרדת.
  _writeState: {},
  // מונה כתיבות לכל מפתח (עולה סינכרונית בכל setItem): קריאה שהתחילה לפני כתיבה ונגמרת אחריה (גם אם הכתיבה כבר
  // הסתיימה והמפתח כבר לא ב-_inflight) מזהה שהתשובה שהגיעה מהשרת ישנה - ראו _loadFromSharePoint.
  _writeGen: {},
  // מפתחות שהקריאה האחרונה שלהם מהשרת נכשלה (תקלה/זמן קצוב/שגיאת שרת - לא "אין קובץ"): מה שהוחזר הוא עותק מקומי
  // ולא בהכרח עדכני. פעולות שמשכתבות נתונים (הוספה/מחיקת אמצעי) לא ממשיכות על סמך קריאה כזו.
  _readFailed: new Set(),
  _cycleFails: 0,   // כמה קריאות נכשלו במחזור הרענון הנוכחי (ההאטה לפי כשלים של עכשיו, לא לפי מפתח ישן שלא נקרא שוב)
  _markReadFailed(key) { this._readFailed.add(key); this._cycleFails++; },
  _readInflight: {},   // מפתח -> {gen, promise}: קריאה של אותו מפתח שכבר באוויר (קוראים נוספים מצטרפים אליה במקום להוריד שוב)
  readFailed(key) { return this._readFailed.has(key); },
  _syncCycleRunning: false,
  REQUEST_TIMEOUT_MS: 30000,
  // הגבלת בקשות מקבילות לשרת: בלי זה פעולה רחבה (הזזת שורה לכל השבועות = מאות בקשות בבת-אחת) יוצרת תור בדפדפן,
  // וזמן ההמתנה בתור נספר כחלק מהזמן הקצוב - בקשות בסוף התור היו מבוטלות עוד לפני שנשלחו.
  MAX_CONCURRENT_REQUESTS: 12,
  // בקשות רקע גדולות (עדכון שורות לשבועות הבאים) הן בעדיפות נמוכה: הן לא תופסות את כל המקומות (נשארים NET_RESERVED_SLOTS
  // פנויים) ולא עוקפות בקשות של המסך - אחרת רענון המסך של המשתמש היה ממתין בתור מאחורי מאות בקשות רקע.
  NET_RESERVED_SLOTS: 4,
  _lowPriorityKeys: new Set(),     // מפתחות שהקריאה/כתיבה שלהם בעדיפות נמוכה (ראו _remapRowStructureForwardImpl)
  _netActive: 0,
  _netQueue: [],
  _netQueueLow: [],
  _netPump() {
    while (this._netQueue.length && this._netActive < this.MAX_CONCURRENT_REQUESTS) { this._netActive++; this._netQueue.shift()(); }
    while (this._netQueueLow.length && this._netActive < this.MAX_CONCURRENT_REQUESTS - this.NET_RESERVED_SLOTS) { this._netActive++; this._netQueueLow.shift()(); }
  },
  async _netAcquire(low) {
    await new Promise(resolve => { (low ? this._netQueueLow : this._netQueue).push(resolve); this._netPump(); });
  },
  _netRelease() {
    this._netActive--;
    this._netPump();
  },

  /** fetch עם זמן קצוב: בקשה תקועה (רשת סודית/שרת לא מגיב) נכשלת אחרי REQUEST_TIMEOUT_MS ולא תוקעת לצמיתות. */
  async _fetch(url, opts, timeoutMs, low) {
    await this._netAcquire(low);
    try {
      if (typeof AbortController === 'undefined') return await fetch(url, opts);
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), timeoutMs || this.REQUEST_TIMEOUT_MS);
      try {
        return await fetch(url, Object.assign({}, opts, { signal: ctrl.signal }));
      } finally {
        clearTimeout(t);
      }
    } finally {
      this._netRelease();
    }
  },

  /** קריאת גוף תשובה עם זמן קצוב: ה-timeout של _fetch מסתיים כשהכותרות הגיעו, וגוף שנתקע באמצע היה תוקע את מחזור הסנכרון לנצח */
  _readJson(response) {
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        try { if (response.body && response.body.cancel) response.body.cancel().catch(() => {}); } catch (e) { /* ignore */ }
        reject(new Error('response body timeout'));
      }, this.REQUEST_TIMEOUT_MS);
      response.json().then(v => { clearTimeout(t); resolve(v); }, e => { clearTimeout(t); reject(e); });
    });
  },

  async _serializedRemoteSave(key, data) {
    const st = this._writeState[key] || (this._writeState[key] = { running: false, pending: null });
    if (st.running) {
      return await new Promise(resolve => {
        if (st.pending) { st.pending.data = data; st.pending.resolvers.push(resolve); }
        else st.pending = { data, resolvers: [resolve] };
      });
    }
    st.running = true;
    let result = false;
    try {
      result = await this._remoteSave(key, data);
      while (st.pending) {
        const nxt = st.pending;
        st.pending = null;
        let r2 = false;
        try { r2 = await this._remoteSave(key, nxt.data); } catch (e) { r2 = false; }
        nxt.resolvers.forEach(res => res(r2));
      }
    } finally {
      st.running = false;
      // כשל חריג באמצע: משחררים כל מי שהמתין
      if (st.pending) { const nxt = st.pending; st.pending = null; nxt.resolvers.forEach(res => res(false)); }
    }
    return result;
  },
  _clone(v) { try { return v === undefined ? v : JSON.parse(JSON.stringify(v)); } catch (e) { return v; } },
  _syncQueueKey: 'pakadex_sync_queue',  // התור נשמר גם ב-localStorage לשרידות רענון
  _lastSyncTs: null,
  _syncing: false,

  /** האם מוגדר שרת מרכזי (SharePoint / רשת צבאית) */
  /**
   * עותק שנפתח מהמחשב (file:// או localhost) כשהשרת המוגדר הוא אתר אחר: אין ממנו גישה לשרת, ולכן עובדים מול הנתונים
   * המקומיים בלבד (אחרת כל קריאה "נכשלת" והטבלאות נשארות ריקות). בשרת האמיתי הכתובת אף פעם לא כזו.
   */
  _isLocalCopy() {
    if (typeof location === 'undefined' || CONFIG.DATA_SOURCE !== 'sharepoint') return false;
    const local = location.protocol === 'file:' || ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
    if (!local) return false;
    try { return new URL(CONFIG.SHAREPOINT.SITE_URL, location.href).host !== location.host; } catch (e) { return false; }
  },

  /**
   * קבצי הגאנט (אקסל מקודד, מגה-בייטים כל אחד): במצב שרת הם לא נשמרים ב-localStorage - כמה כאלה ממלאים את כל
   * האחסון של הדפדפן (ואז שום שמירה אחרת לא נשמרת מקומית) ומכבידים על הזיכרון.
   */
  _isBigKey(key) {
    return /^pakadex_excel_/.test(key) && this._isRemote();
  },

  _isRemote() {
    if (this._isLocalCopy()) return false;
    return CONFIG.DATA_SOURCE === 'sharepoint' || CONFIG.DATA_SOURCE === 'military_net';
  },

  /**
   * מקודדת נתיב שרת (server-relative URL) לשימוש בטוח בתוך פונקציית OData כמו
   * GetFileByServerRelativeUrl('...') - מקודדת כל מקטע בנפרד (לא את ה-'/' עצמו), כדי
   * שתווים מיוחדים בשם תיקייה/קובץ (עברית, רווחים, גרשיים) לא ישברו את התחביר של קריאת
   * ה-REST (במיוחד גרש בודד ' שהיה מסיים את המחרוזת המצוטטת של הפונקציה באמצע השם).
   */
  _encodeSpPath(path) {
    return String(path).split('/').map(seg => encodeURIComponent(seg)).join('/');
  },

  /** שמירה בפועל מול השרת המרכזי המתאים */
  async _remoteSave(key, data) {
    if (CONFIG.DATA_SOURCE === 'sharepoint') return await this._saveToSharePoint(key, data);
    if (CONFIG.DATA_SOURCE === 'military_net') return await this._saveToMilitaryNet(key, data);
    return true;
  },

  /**
   * טעינת נתונים לפי מפתח (Key)
   */
  async getItem(key) {
    if (CONFIG.DATA_SOURCE === 'sharepoint' && !this._isLocalCopy()) {
      return await this._loadFromSharePoint(key);
    } else if (CONFIG.DATA_SOURCE === 'military_net') {
      return await this._loadFromMilitaryNet(key);
    } else {
      // ברירת מחדל: LocalStorage
      const val = localStorage.getItem(key);
      return val ? JSON.parse(val) : null;
    }
  },

  /**
   * שמירת נתונים לפי מפתח (Key) - מנגנון היברידי (אפיון חלק 2):
   * 1. שמירה מקומית מיידית ב-localStorage (גיבוי + מהירות תגובה).
   * 2. במצב שרת: ניסיון סנכרון אסינכרוני; כשל -> הכנסה לתור לניסיון חוזר.
   */
  async setItem(key, data) {
    // מעדכנים קודם כל במטמון וב-localStorage לגיבוי (סינכרוני, לפני כל await)
    try {
      if (!this._isBigKey(key)) localStorage.setItem(key, JSON.stringify(data));
    } catch (e) {
      console.warn('LocalStorage save failed:', e);
      // מציגה אזהרה גלויה למשתמש (במקום לבלוע את הכשל בשקט) - ראו _handleStorageWriteFailure
      // ב-script.js. script.js נטען אחרי הקובץ הזה, אבל setItem תמיד נקראת בזמן ריצה
      // (בתגובה לפעולת משתמש), אז הפונקציה כבר מוגדרת גלובלית עד אז.
      if (typeof window !== 'undefined' && typeof window._handleStorageWriteFailure === 'function') {
        window._handleStorageWriteFailure(e);
      }
    }

    if (!this._isRemote()) return true;

    this._writeGen[key] = (this._writeGen[key] || 0) + 1;
    this._inflight[key] = data;
    // המפתח נרשם בתור (גם ב-localStorage) לפני השליחה ויוצא ממנו רק אחרי הצלחה: משתמש שסוגר את הדף/עובר עמוד בזמן שהשמירה
    // עוד באוויר לא מאבד את העריכה - בטעינה הבאה היא נשלחת מהתור (flushQueue מדלגת על מפתח שבאוויר, ולכן אין שליחה כפולה)
    this._enqueue(key, data);
    let ok = false;
    try {
      if (navigator.onLine) {
        ok = await this._serializedRemoteSave(key, data);
      }
      if (ok) {
        this._lastSyncTs = Date.now();
        // אם בינתיים נכתב ערך חדש יותר לאותו מפתח - התור/ה-inflight שלו שייכים לכתיבה החדשה, לא נוגעים
        if (this._inflight[key] === data) this._dequeue(key);
      } else if (this._inflight[key] === data) {
        this._enqueue(key, data);
      }
    } finally {
      if (this._inflight[key] === data) delete this._inflight[key];
    }
    this._notifyStatus();
    return ok;
  },

  /* ---------- תור סנכרון (Offline Queue) ---------- */
  // בתור נשמרת רק רשימת המפתחות (הנתונים עצמם כבר שמורים ב-localStorage תחת המפתח שלהם, ע"י setItem) - אחרת כל
  // טבלה שנכשלה נשמרה פעמיים ומכסת ה-localStorage הייתה נחצית והתור אובד בשקט אחרי רענון.
  _loadQueue() {
    try {
      const raw = JSON.parse(localStorage.getItem(this._syncQueueKey) || '[]');
      if (Array.isArray(raw)) {
        const out = {};
        raw.forEach(k => { const v = localStorage.getItem(k); if (v !== null) { try { out[k] = JSON.parse(v); } catch (e) { /* פגום - מדלגים */ } } });
        return out;
      }
      return raw && typeof raw === 'object' ? raw : {};   // פורמט ישן: אובייקט מפתח->נתונים
    } catch (e) { return {}; }
  },
  _persistQueue() {
    try { localStorage.setItem(this._syncQueueKey, JSON.stringify(Object.keys(this._syncQueue))); } catch (e) {}
  },
  _enqueue(key, data) {
    this._syncQueue[key] = data;
    this._persistQueue();
  },
  _dequeue(key) {
    if (Object.prototype.hasOwnProperty.call(this._syncQueue, key)) {
      delete this._syncQueue[key];
      this._persistQueue();
    }
  },
  pendingCount() { return Object.keys(this._syncQueue).length; },

  /** מנסה לשלוח את כל הפריטים הממתינים בתור לשרת */
  async flushQueue() {
    if (this._syncing || !this._isRemote() || !navigator.onLine || this._isSharePointDisabled()) return;
    this._syncing = true;
    try {
      const keys = Object.keys(this._syncQueue);
      let failedInARow = 0;
      for (const key of keys) {
        // המפתח יצא מהתור בזמן שחיכינו (שמירה רגילה הצליחה) - אין מה לשלוח. בלי הבדיקה sent היה undefined והשרת
        // היה מקבל בקשה בלי גוף ודורס את הקובץ בקובץ ריק.
        if (!Object.prototype.hasOwnProperty.call(this._syncQueue, key)) continue;
        // כתיבה חדשה יותר של אותו מפתח באוויר: היא (ולא הערך הישן שבתור) קובעת מה יישלח ומה יישאר בתור. שליחת הישן
        // דרך המיזוג "האחרון מנצח" הייתה דורסת אותה בגרסה ישנה.
        if (Object.prototype.hasOwnProperty.call(this._inflight, key)) continue;
        const sent = this._syncQueue[key];
        if (sent === undefined) { this._dequeue(key); continue; }
        const ok = await this._serializedRemoteSave(key, sent);
        if (ok) {
          this._lastSyncTs = Date.now();
          // מסירים מהתור רק אם לא נכנס בינתיים ערך חדש יותר לאותו מפתח (נשלח ישן, ושינוי חדש עוד ממתין)
          if (this._syncQueue[key] === sent) this._dequeue(key);
          failedInARow = 0;
        } else {
          // מפתח אחד שנכשל (למשל קובץ נעול/גדול מדי/אין הרשאה עליו) לא עוצר את שאר התור: ממשיכים למפתח הבא. עוצרים רק
          // כשנראה שאין חיבור בכלל (כמה כשלונות ברצף / מנותקים / ההרשאה נדחתה) - וננסה שוב בסבב הבא
          failedInARow++;
          if (failedInARow >= 3 || !navigator.onLine || this._isSharePointDisabled()) break;
        }
      }
    } finally {
      this._syncing = false;
      this._notifyStatus();
    }
  },

  /** מחזיר את מצב הסנכרון הנוכחי (לחיווי בממשק) */
  getSyncStatus() {
    return {
      remote: this._isRemote(),
      online: navigator.onLine,
      pending: this.pendingCount(),
      lastSync: this._lastSyncTs,
      disabled: this._isSharePointDisabled()
    };
  },

  _notifyStatus() {
    if (typeof window !== 'undefined' && typeof window.updateSyncIndicator === 'function') {
      try { window.updateSyncIndicator(); } catch (e) {}
    }
  },

  /**
   * טעינה מ-SharePoint REST API
   */
  /* ---------- טעינת עמוד ---------- */
  // העמוד קורא עשרות קבצים, רובם אחד אחרי השני וחלקם כמה פעמים. בתחילת הטעינה מבקשים מראש ובמקביל את הקבצים
  // שהעמוד קרא בפעם הקודמת, ועד סוף הטעינה קריאה חוזרת לאותו קובץ מקבלת את אותה תשובה.
  _pass: null,
  // רשימות שקוראים, משנים וכותבים בחזרה: מקבלות את התשובה המוקדמת פעם אחת בלבד, ואז נקראות שוב מהשרת
  _passOnce: /Requests_|Stacked|hipokEntries|hipokImportedIds|pendingImport|notifications/,
  beginPageLoad(keys) {
    if (CONFIG.DATA_SOURCE !== 'sharepoint' || !this._isRemote()) return;
    this._pass = { cache: new Map(), read: new Set() };
    keys.forEach(key => this._passStore(key, this._readShared(key)));
    this._passTimer = setTimeout(() => this.endPageLoad(), 15000);
  },
  /** מסיימת את הטעינה ומחזירה את המפתחות שנקראו בה */
  endPageLoad() {
    clearTimeout(this._passTimer);
    const read = this._pass ? Array.from(this._pass.read) : [];
    this._pass = null;
    return read;
  },
  _passStore(key, promise) {
    promise.catch(() => {});
    this._pass.cache.set(key, { gen: this._writeGen[key] || 0, at: Date.now(), promise });
  },

  async _loadFromSharePoint(key) {
    const pass = this._pass;
    if (!pass) return this._readShared(key);
    pass.read.add(key);
    const once = this._passOnce.test(key) && !key.endsWith('_published');   // מה שהופץ רק נקרא
    const hit = pass.cache.get(key);
    if (hit) {
      if (once) pass.cache.delete(key);
      const unchanged = hit.gen === (this._writeGen[key] || 0) && Date.now() - hit.at < 15000 && !this.hasPendingWrite(key);
      if (unchanged) {
        const value = await hit.promise;
        if (!this.readFailed(key)) return this._clone(value);
      }
      pass.cache.delete(key);
    }
    const promise = this._readShared(key);
    if (!once && this._pass === pass) this._passStore(key, promise);
    return this._clone(await promise);
  },

  async _readShared(key) {
    // כמה קוראים של אותו מפתח באותו רגע (רענון, טעינה, בדיקות) מצטרפים לקריאה אחת במקום להוריד את אותו קובץ כמה פעמים.
    // רק אם בינתיים לא נכתב המפתח הזה (אחרת לכל קורא מגיע הערך המעודכן לפי הכללים שלו)
    const gen = this._writeGen[key] || 0;
    const running = this._readInflight[key];
    if (running && running.gen === gen
      && !Object.prototype.hasOwnProperty.call(this._inflight, key) && !Object.prototype.hasOwnProperty.call(this._syncQueue, key)) {
      return this._clone(await running.promise);
    }
    const promise = this._loadFromSharePointImpl(key);
    this._readInflight[key] = { gen, promise };
    try { return await promise; } finally {
      if (this._readInflight[key] && this._readInflight[key].promise === promise) delete this._readInflight[key];
    }
  },

  async _loadFromSharePointImpl(key) {
    if (this._isSharePointDisabled()) {
      this._markReadFailed(key);
      const val = localStorage.getItem(key);
      return val ? JSON.parse(val) : null;
    }

    // ערך שנכתב מקומית ועדיין לא הגיע לשרת (בדרך / בתור ניסיון חוזר) הוא העדכני ביותר
    // עותק (לא ההפניה החיה): קורא שמשנה את התוצאה לא ישנה את מה שעדיין ממתין להישלח לשרת / אובייקט משותף בין מפתחות
    this._readFailed.delete(key);
    if (Object.prototype.hasOwnProperty.call(this._inflight, key)) return this._clone(this._inflight[key]);
    if (Object.prototype.hasOwnProperty.call(this._syncQueue, key)) return this._clone(this._syncQueue[key]);

    // כתיבה מקומית שהתחילה (ואולי אפילו הסתיימה) בזמן שהקריאה הזו באוויר הופכת את תשובת השרת לישנה: הערך המקומי
    // העדכני קובע, ותשובת השרת לא נכתבת ל-localStorage (שם נמצא העותק היחיד של עריכה שעוד לא הגיעה לשרת).
    const gen0 = this._writeGen[key] || 0;
    const isStale = () => (this._writeGen[key] || 0) !== gen0
      || Object.prototype.hasOwnProperty.call(this._inflight, key)
      || Object.prototype.hasOwnProperty.call(this._syncQueue, key);
    const localNow = () => {
      if (Object.prototype.hasOwnProperty.call(this._inflight, key)) return this._clone(this._inflight[key]);
      if (Object.prototype.hasOwnProperty.call(this._syncQueue, key)) return this._clone(this._syncQueue[key]);
      try { const v = localStorage.getItem(key); return v ? JSON.parse(v) : null; } catch (e) { return null; }
    };

    const fileName = `${key}.txt`;
    // רשימת נתיבי-גיבוי לדוגמה (placeholder) הוסרה - הנתיב האמיתי מוגדר עכשיו ב-
    // CONFIG.SHAREPOINT.FOLDER_PATH, ונתיבי הדוגמה הישנים ('PakadexData/PakadexData')
    // תמיד היו נכשלים בכל מקרה מול השרת האמיתי (404 מיותר בכל טעינה).
    const uniquePaths = [CONFIG.SHAREPOINT.FOLDER_PATH].filter(Boolean);

    for (const folderPath of uniquePaths) {
      const url = `${CONFIG.SHAREPOINT.SITE_URL}/_api/web/GetFileByServerRelativeUrl('${this._encodeSpPath(folderPath + '/' + fileName)}')/$value`;

      try {
        const headers = { 'Accept': 'application/json;odata=verbose' };

        // cache:'no-store' - בלי זה הדפדפן/הפרוקסי עלול להגיש עותק ישן של הקובץ שנשמר הרגע (עד שפג תוקפו)
        const response = await this._fetch(url, {
          method: 'GET',
          headers,
          credentials: 'same-origin',
          cache: 'no-store'
        }, undefined, this._lowPriorityKeys.has(key));
        // ייתכן שבינתיים (בזמן הבקשה) נכתב ערך חדש - הוא קובע
        if (isStale()) return localNow();
        if (!response.ok && response.status !== 404) this._markReadFailed(key);

        if (response.ok) {
          const data = await this._readJson(response);
          if (isStale()) return localNow();
          // כותבים גם ל-localStorage (לא רק ל-_cache בזיכרון) - קוד רב באפליקציה קורא נתונים
          // דרך localStorage.getItem ישיר (לביצועים, למשל בזמן הקלדה) ולא דרך DataService/
          // fetchTableData בכל מקום; בלי הכתיבה הזו, שליפה מוצלחת מ-SharePoint הייתה נשארת
          // "תקועה" רק ב-_cache הזמני (נמחק ברענון עמוד) ואף פעם לא נראית לקוד שקורא ישירות
          // מ-localStorage - כלומר נתונים ששמור מכשיר אחר היו "נעלמים" עד לכתיבה מקומית מפורשת.
          if (!this._isBigKey(key)) { try { localStorage.setItem(key, JSON.stringify(data)); } catch (e) {} }
          return data;
        }

        if (response.status === 401) {
          if (!this._isSharePointDisabled()) {
            const isLocal = location.hostname === '127.0.0.1' || location.hostname === 'localhost';
            const msg = isLocal
              ? `[SharePoint] 401: הרצה מקומית ב-${location.hostname} (מעבר שקט ל-localStorage cache למשך דקה).`
              : `[SharePoint] 401 Unauthorized: שגיאת הרשאה מול SharePoint במיקום ${location.hostname} (מעבר שקט ל-localStorage cache למשך דקה).`;
            console.info(msg);
            this._disableSharePointTemporarily();
          }
          break;
        }
      } catch (error) {
        // ממשיכים לנתיב הבא
        this._markReadFailed(key);
      }
    }

    // אם לא נמצא ב-SharePoint, חוזרים ל-cache ב-localStorage
    const val = localStorage.getItem(key);
    return val ? JSON.parse(val) : null;
  },

  /* ---------- שמירה שממזגת תאים (טבלאות דרישה של יחידה, ראו script.js _flushUnitKey) ---------- */

  /** האם יש כתיבה של הקובץ כולו שעוד בדרך לשרת או בתור ניסיון חוזר */
  hasPendingWrite(key) {
    // בלי שרת (עותק מקומי) אין מה להמתין לו: תור שנשאר מגרסה קודמת לעולם לא נשלח, ובלי זה הוא חוסם את השמירה
    if (!this._isRemote()) return false;
    return Object.prototype.hasOwnProperty.call(this._inflight, key) || Object.prototype.hasOwnProperty.call(this._syncQueue, key);
  },

  /**
   * קריאה מהשרת עצמו - בלי העותקים המקומיים/הממתינים.
   * @returns {Promise<{ok: boolean, data: any}>} ok=false כשהקריאה נכשלה (להבדיל מקובץ שלא קיים - data=null)
   */
  async readServer(key) {
    const local = () => { try { const v = localStorage.getItem(key); return v ? JSON.parse(v) : null; } catch (e) { return null; } };
    if (!this._isRemote()) return { ok: true, data: local() };
    if (CONFIG.DATA_SOURCE === 'military_net') {
      try { return { ok: true, data: await this._loadFromMilitaryNet(key) }; } catch (e) { return { ok: false, data: null }; }
    }
    if (!navigator.onLine || this._isSharePointDisabled()) return { ok: false, data: null };
    const url = `${CONFIG.SHAREPOINT.SITE_URL}/_api/web/GetFileByServerRelativeUrl('${this._encodeSpPath(CONFIG.SHAREPOINT.FOLDER_PATH + '/' + key + '.txt')}')/$value`;
    try {
      const response = await this._fetch(url, { method: 'GET', headers: { 'Accept': 'application/json;odata=verbose' }, credentials: 'same-origin', cache: 'no-store' });
      if (response.status === 404) return { ok: true, data: null };
      if (!response.ok) {
        if (response.status === 401) this._disableSharePointTemporarily();
        return { ok: false, data: null };
      }
      return { ok: true, data: await this._readJson(response) };
    } catch (e) {
      return { ok: false, data: null };
    }
  },

  /**
   * כתיבה לשרת בלי להכניס את הקובץ השלם לתור ניסיון חוזר: כשלון מוחזר לקורא, שקורא שוב מהשרת וממזג מחדש.
   * (עותק שלם שנשלח אחר כך מהתור היה דורס את מה שאחרים כתבו בינתיים.)
   */
  async writeServer(key, data) {
    try { if (!this._isBigKey(key)) localStorage.setItem(key, JSON.stringify(data)); } catch (e) {
      if (typeof window !== 'undefined' && typeof window._handleStorageWriteFailure === 'function') window._handleStorageWriteFailure(e);
    }
    if (!this._isRemote()) return true;
    this._writeGen[key] = (this._writeGen[key] || 0) + 1;
    this._inflight[key] = data;
    let ok = false;
    try {
      if (navigator.onLine) ok = await this._serializedRemoteSave(key, data);
    } finally {
      if (this._inflight[key] === data) delete this._inflight[key];
    }
    if (ok) {
      this._lastSyncTs = Date.now();
      // הערך שנכתב עכשיו הוא העדכני: ערך ישן יותר של אותו מפתח שממתין בתור לא יישלח אחריו וידרוס אותו
      if (Object.prototype.hasOwnProperty.call(this._syncQueue, key)) this._dequeue(key);
    }
    this._notifyStatus();
    return ok;
  },

  /**
   * משיכת FormDigestValue מ-SharePoint לאימות בקשות POST
   */
  _digestCache: { value: '', expires: 0, pending: null },

  async getFormDigest(forceRefresh) {
    const elem = document.getElementById('__REQUESTDIGEST');
    if (!forceRefresh && elem && elem.value) return elem.value;
    // מטמון (עד ~25 דקות): בלי זה כל שמירה בודדת הוסיפה בקשת contextinfo נוספת - שמירות רבות ברצף (למשל
    // הזזת שורה לכל השבועות) נמשכו פי שניים. הבקשה המקבילה משותפת (pending) כדי לא לשלוח אותה כמה פעמים.
    const c = this._digestCache;
    if (!forceRefresh && c.value && Date.now() < c.expires) return c.value;
    if (c.pending) return await c.pending;
    c.pending = (async () => {
      try {
        const res = await this._fetch(`${CONFIG.SHAREPOINT.SITE_URL}/_api/contextinfo`, {
          method: 'POST',
          headers: { 'Accept': 'application/json;odata=verbose' },
          credentials: 'same-origin'
        });
        if (res.ok) {
          const data = await this._readJson(res);
          const info = data.d?.GetContextWebInformation;
          const value = info?.FormDigestValue || '';
          const ttl = Math.max(60, (Number(info?.FormDigestTimeoutSeconds) || 1800) - 300);   // מרווח ביטחון של 5 דקות
          if (value) { c.value = value; c.expires = Date.now() + ttl * 1000; }
          return value;
        }
      } catch (e) {
        console.warn('[SharePoint] Could not fetch FormDigest:', e);
      }
      return '';
    })();
    try { return await c.pending; } finally { c.pending = null; }
  },

  /**
   * רשימת כל המפתחות (שמות הקבצים בלי הסיומת .txt) שקיימים כרגע בתיקיית הנתונים בשרת - בקריאה אחת (עם
   * דפדוף). מאפשרת לפעולות שסורקות הרבה שבועות (הזזת/מחיקת שורה לכל השבועות הבאים) לדלג על קריאות לקבצים
   * שלא קיימים בכלל (404 מיותרים). מחזירה null אם אין שרת מרכזי / הקריאה נכשלה - אז הקוד חוזר להתנהגות
   * הישנה (ניסיון קריאה לכל מפתח).
   * @returns {Promise<Set<string>|null>}
   */
  /**
   * גודל קובץ נתונים בשרת בלי להוריד את התוכן. 0 = אין קובץ, null = לא ניתן לדעת.
   * בקשה לקובץ בודד (לא רשימת התיקייה): רשימת תיקייה ב-SharePoint נכשלת כשיש בה אלפי קבצים.
   */
  async getRemoteSize(key) {
    if (!this._isRemote() || this._isSharePointDisabled()) return null;
    try {
      const path = this._encodeSpPath(CONFIG.SHAREPOINT.FOLDER_PATH + '/' + key + '.txt');
      const url = `${CONFIG.SHAREPOINT.SITE_URL}/_api/web/GetFileByServerRelativeUrl('${path}')?$select=Exists,Length`;
      const res = await this._fetch(url, { method: 'GET', headers: { 'Accept': 'application/json;odata=verbose' }, credentials: 'same-origin', cache: 'no-store' });
      if (res.status === 404) return 0;
      if (!res.ok) return /FileNotFound|does not exist|-2130575338|-2147024894/i.test(await res.text()) ? 0 : null;
      const d = (await this._readJson(res)).d || {};
      return d.Exists === false ? 0 : (Number(d.Length) || 0);
    } catch (e) {
      return null;
    }
  },

  async listRemoteKeys() {
    if (CONFIG.DATA_SOURCE !== 'sharepoint' || this._isLocalCopy() || this._isSharePointDisabled()) return null;
    try {
      const folder = CONFIG.SHAREPOINT.FOLDER_PATH;
      let url = `${CONFIG.SHAREPOINT.SITE_URL}/_api/web/GetFolderByServerRelativeUrl('${this._encodeSpPath(folder)}')/Files?$select=Name&$top=5000`;
      const out = new Set();
      for (let page = 0; page < 50 && url; page++) {
        const res = await this._fetch(url, { method: 'GET', headers: { 'Accept': 'application/json;odata=verbose' }, credentials: 'same-origin', cache: 'no-store' });
        if (!res.ok) return null;
        const data = await this._readJson(res);
        const results = (data.d && data.d.results) || [];
        results.forEach(f => { if (f && typeof f.Name === 'string') out.add(f.Name.replace(/\.txt$/, '')); });
        url = (data.d && data.d.__next) || null;
      }
      return out;
    } catch (e) {
      return null;
    }
  },

  /**
   * מחפשת משתמש ב-SharePoint (People Picker - אותו מנגנון בדיוק שמפעילה תיבת "הוסף
   * חברים" הרגילה בממשק הרשאות האתר) לפי מספר אישי/שם, ומוסיפה אותו לקבוצת הרשאות
   * העריכה של האתר. נועדה לפתור בעיה חוזרת: הוספת משתמש ברשימה הפנימית של PAKADEX
   * (users.html) לא מעניקה בפועל גישה ל-SharePoint עצמו - אלה שתי מערכות הרשאה
   * נפרדות לחלוטין, וזה גרם כמה פעמים ל"Access Denied" אצל משתמשים שנוספו רק
   * ב"אתר שלנו". הפעולה דורשת שלמשתמש המחובר שמריץ אותה תהיה בעצמו הרשאת "ניהול
   * הרשאות" באתר (Owner/Full Control) - אחרת השרת מחזיר 403 והפונקציה נכשלת בשקט
   * (הקוראים לה צריכים להציג הודעה ולהנחות הוספה ידנית כגיבוי).
   * @param {string} query - מספר אישי או שם לחיפוש ב-SharePoint
   * @param {string} [groupName] - שם קבוצת ה-SharePoint; ברירת מחדל CONFIG.SHAREPOINT.EDITOR_GROUP_NAME
   * @returns {Promise<{ok:boolean, error?:string, matchedName?:string}>}
   */
  async addUserToSharePointGroup(query, groupName) {
    if (typeof CONFIG === 'undefined' || CONFIG.DATA_SOURCE !== 'sharepoint') {
      return { ok: false, error: 'not-sharepoint' };
    }
    const group = groupName || CONFIG.SHAREPOINT.EDITOR_GROUP_NAME;
    if (!group) return { ok: false, error: 'no-group-configured' };
    if (!query || !String(query).trim()) return { ok: false, error: 'empty-query' };

    const digest = await this.getFormDigest();
    if (!digest) return { ok: false, error: 'no-digest' };

    // שלב 1: פתירת המחרוזת לזהות Claims מלאה (למשל i:0#.w|domain\username) - בלי זה
    // אי אפשר לדעת את שם הדומיין/פורמט ה-claims של הפרמה הספציפית מבלי לתחזק אותו
    // בקונפיג בנפרד; ה-People Picker כבר עושה את זה נכון בכל פריסה.
    let resolvedKey, matchedName;
    try {
      const searchUrl = `${CONFIG.SHAREPOINT.SITE_URL}/_api/SP.UI.ApplicationPages.ClientPeoplePickerWebServiceInterface.clientPeoplePickerSearchUser`;
      const searchRes = await fetch(searchUrl, {
        method: 'POST',
        headers: {
          'Accept': 'application/json;odata=verbose',
          'Content-Type': 'application/json;odata=verbose',
          'X-RequestDigest': digest
        },
        credentials: 'same-origin',
        body: JSON.stringify({
          queryParams: {
            __metadata: { type: 'SP.UI.ApplicationPages.ClientPeoplePickerQueryParameters' },
            AllowEmailAddresses: true,
            AllowMultipleEntities: false,
            AllUrlZones: false,
            MaximumEntitySuggestions: 5,
            PrincipalSource: 15,
            PrincipalType: 1,
            QueryString: String(query).trim()
          }
        })
      });
      if (!searchRes.ok) return { ok: false, error: `people-picker-http-${searchRes.status}` };
      const searchData = await this._readJson(searchRes);
      const rawResults = searchData.d && searchData.d.ClientPeoplePickerSearchUser;
      const results = rawResults ? JSON.parse(rawResults) : [];
      if (!results.length) return { ok: false, error: 'user-not-found-in-sharepoint' };
      resolvedKey = results[0].Key;
      matchedName = results[0].DisplayText || results[0].Description || String(query);
    } catch (e) {
      return { ok: false, error: 'people-picker-failed' };
    }

    // שלב 2: הוספה בפועל לקבוצה עם הזהות שנפתרה - קריאה זו גם "מבטיחה" (ensures) את
    // המשתמש ברשימת המשתמשים של האתר וגם מוסיפה אותו לקבוצה, בקריאה אחת.
    // חשוב: פונים לקבוצה לפי מספר ה-ID שלה (sitegroups(ID)) ולא לפי getbyname('<שם
    // בעברית>') - שם קבוצה בעברית בתוך נתיב ה-URL עצמו (בניגוד לגוף הבקשה, ששם עברית
    // תמיד בטוחה) נכשל עם 500 באתר הצבאי המסווג הזה, ככל הנראה בגלל חסימת "high-bit
    // characters" ב-URL ברמת ה-IIS/WAF (אפיון QA בפועל). _resolveGroupId פותרת את השם
    // למספר פעם אחת (קריאת GET רגילה, בלי השם בתוך ה-URL) ושומרת אותו במטמון.
    try {
      const groupId = await this._resolveGroupId(group, digest);
      const addUrl = groupId !== null
        ? `${CONFIG.SHAREPOINT.SITE_URL}/_api/web/sitegroups(${groupId})/users`
        : `${CONFIG.SHAREPOINT.SITE_URL}/_api/web/sitegroups/getbyname('${encodeURIComponent(group)}')/users`;
      const addRes = await fetch(addUrl, {
        method: 'POST',
        headers: {
          'Accept': 'application/json;odata=verbose',
          'Content-Type': 'application/json;odata=verbose',
          'X-RequestDigest': digest
        },
        credentials: 'same-origin',
        body: JSON.stringify({ __metadata: { type: 'SP.User' }, LoginName: resolvedKey })
      });
      if (!addRes.ok) {
        if (addRes.status === 403) return { ok: false, error: 'no-permission-to-manage-group' };
        return { ok: false, error: `add-http-${addRes.status}` };
      }
      return { ok: true, matchedName };
    } catch (e) {
      return { ok: false, error: 'add-failed' };
    }
  },

  _groupIdCache: {},

  /**
   * מנקה מחרוזת השוואה משני מקורות "רעש" נפוצים בשמות שמערבבים לטינית ועברית (בדיוק
   * המצב של "PAKADEX חברי"): תווי כיווניות בלתי-נראים לגמרי (LRM/RLM/הטבעות/בידודי
   * כיווניות/BOM) ש-Windows/SharePoint לפעמים מטביעים אוטומטית כשמחברים טקסט LTR
   * ו-RTL יחד כדי להבטיח תצוגה נכונה, וגם רווחים כפולים/מובילים/סוגרים - כל אלה
   * בלתי-נראים לגמרי בצילום מסך אבל שוברים השוואת מחרוזות רגילה (===).
   */
  _normalizeGroupTitle(s) {
    // ​-‏: zero-width space/non-joiner/joiner + LRM/RLM
    // ‪-‮: LRE/RLE/PDF/LRO/RLO (הטבעות/דריסות כיווניות)
    // ⁦-⁩: LRI/RLI/FSI/PDI (בידודי כיווניות)
    // ﻿: BOM / zero-width no-break space
    return String(s || '')
      .replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, '')
      .replace(/\s+/g, ' ')
      .trim();
  },

  /**
   * פותרת שם קבוצת SharePoint למספר ה-ID המספרי שלה, דרך רשימת כל קבוצות האתר
   * (_api/web/sitegroups - כתובת ASCII קבועה; השם בעברית מגיע רק בתוך גוף התשובה,
   * לא בתוך ה-URL של הבקשה) - כדי לאפשר קריאת sitegroups(ID) שאינה תלויה בכלל בשם
   * הקבוצה בתוך נתיב ה-URL. מוחזר null אם הקבוצה לא נמצאה או שהקריאה נכשלה, ואז
   * הקוד הקורא נופל בחזרה לנתיב getbyname הישן.
   * ההשוואה עצמה מנורמלת (ראו _normalizeGroupTitle) ולא === גולמי - כי שם קבוצה
   * שמערבב "PAKADEX" (לטיני) עם מילה עברית (למשל "PAKADEX חברי") נראה תקין וזהה
   * לחלוטין בכל צילום מסך, אבל בפועל עלול להכיל תו כיווניות בלתי-נראה שהוטבע
   * אוטומטית כשהקבוצה נוצרה - וגורם ל-=== רגיל להיכשל בשקט (אפיון QA בפועל: ניסיון
   * אמיתי להוסיף משתמש נכשל עם add-http-500, כי ה-ID לא נפתר ונפלנו לנתיב ה-getbyname
   * הישן שכבר ידוע ששובר על שם בעברית ב-URL - ראו ההערה למעלה).
   * @returns {Promise<number|null>}
   */
  async _resolveGroupId(groupName, digest) {
    if (Object.prototype.hasOwnProperty.call(this._groupIdCache, groupName)) {
      return this._groupIdCache[groupName];
    }
    try {
      const res = await fetch(`${CONFIG.SHAREPOINT.SITE_URL}/_api/web/sitegroups`, {
        method: 'GET',
        headers: {
          'Accept': 'application/json;odata=verbose',
          'X-RequestDigest': digest
        },
        credentials: 'same-origin'
      });
      if (!res.ok) { this._groupIdCache[groupName] = null; return null; }
      const data = await this._readJson(res);
      const list = (data.d && data.d.results) || [];
      const target = this._normalizeGroupTitle(groupName);
      const match = list.find(g => this._normalizeGroupTitle(g.Title) === target);
      const id = match ? match.Id : null;
      this._groupIdCache[groupName] = id;
      return id;
    } catch (e) {
      this._groupIdCache[groupName] = null;
      return null;
    }
  },

  /**
   * שמירה ל-SharePoint REST API (File Upload / Overwrite)
   */
  async _saveToSharePoint(key, data) {
    if (this._isSharePointDisabled()) {
      return false;
    }

    const fileName = `${key}.txt`;
    const uniquePaths = [CONFIG.SHAREPOINT.FOLDER_PATH].filter(Boolean);
    const digest = await this.getFormDigest();

    for (const folderPath of uniquePaths) {
      const url = `${CONFIG.SHAREPOINT.SITE_URL}/_api/web/GetFolderByServerRelativeUrl('${this._encodeSpPath(folderPath)}')/Files/add(url='${encodeURIComponent(fileName)}',overwrite=true)`;

      try {
        const headers = {
          'Accept': 'application/json;odata=verbose',
          'Content-Type': 'application/json;charset=utf-8'
        };
        if (digest) {
          headers['X-RequestDigest'] = digest;
        }

        let response = await this._fetch(url, {
          method: 'POST',
          headers: headers,
          credentials: 'same-origin',
          body: JSON.stringify(data)
        }, undefined, this._lowPriorityKeys.has(key));

        // ה-digest שבמטמון פג תוקף (403) - מרעננים פעם אחת ומנסים שוב
        if (response.status === 403) {
          const fresh = await this.getFormDigest(true);
          if (fresh) {
            headers['X-RequestDigest'] = fresh;
            response = await this._fetch(url, { method: 'POST', headers: headers, credentials: 'same-origin', body: JSON.stringify(data) }, undefined, this._lowPriorityKeys.has(key));
          }
        }

        if (response.ok) {
          try { if (response.body && response.body.cancel) response.body.cancel().catch(() => {}); } catch (e) { /* ignore */ }   // התשובה לא נקראת: משחררים את החיבור
          return true;
        }

        if (response.status === 401) {
          if (!this._isSharePointDisabled()) {
            const isLocal = location.hostname === '127.0.0.1' || location.hostname === 'localhost';
            const msg = isLocal
              ? `[SharePoint] 401: הרצה מקומית ב-${location.hostname} (שמירה ב-localStorage למשך דקה).`
              : `[SharePoint] 401 Unauthorized: שגיאת הרשאה מול SharePoint במיקום ${location.hostname} (שמירה ב-localStorage למשך דקה).`;
            console.info(msg);
            this._disableSharePointTemporarily();
          }
          break;
        }
      } catch (error) {
        // ממשיכים לנתיב הבא
      }
    }

    console.error(`[SharePoint] Failed to save ${key} to SharePoint folders.`);
    return false;
  },

  /**
   * טעינה משרת API ברשת הצבאית
   */
  async _loadFromMilitaryNet(key) {
    const url = `${CONFIG.MILITARY_NET.BASE_URL}/data/${key}`;
    try {
      const headers = { 'Accept': 'application/json' };
      if (CONFIG.MILITARY_NET.API_KEY) {
        headers['X-API-Key'] = CONFIG.MILITARY_NET.API_KEY;
      }
      const response = await fetch(url, { method: 'GET', headers });
      if (!response.ok) return null;
      const data = await this._readJson(response);
      // ראו הערה מקבילה ב-_loadFromSharePoint - חייבים לכתוב גם ל-localStorage, לא רק ל-_cache,
      // כדי שקוד שקורא ישירות מ-localStorage.getItem (בלי דרך DataService) יראה נתונים ששמורים
      // בשרת ברגע שמישהו כן שלף אותם, במקום להישאר תקוע על מטמון מקומי ריק/מיושן.
      try { localStorage.setItem(key, JSON.stringify(data)); } catch (e) {}
      return data;
    } catch (error) {
      console.error(`[MilitaryNet] GET error for ${key}:`, error);
      const val = localStorage.getItem(key);
      return val ? JSON.parse(val) : null;
    }
  },

  /**
   * שמירה לשרת API ברשת הצבאית
   */
  async _saveToMilitaryNet(key, data) {
    const url = `${CONFIG.MILITARY_NET.BASE_URL}/data/${key}`;
    try {
      const headers = { 
        'Content-Type': 'application/json',
        'Accept': 'application/json'
      };
      if (CONFIG.MILITARY_NET.API_KEY) {
        headers['X-API-Key'] = CONFIG.MILITARY_NET.API_KEY;
      }
      const response = await fetch(url, {
        method: 'POST',
        headers: headers,
        body: JSON.stringify(data)
      });
      return response.ok;
    } catch (error) {
      console.error(`[MilitaryNet] POST error for ${key}:`, error);
      return false;
    }
  },

  /**
   * הפעלת סנכרון אוטומטי ברקע (Live Polling + Push Queue).
   * טוענת את התור השמור, מנסה לרוקן אותו בכל סבב וכאשר החיבור חוזר,
   * ומריצה את ה-callback לרענון הנתונים.
   */
  startAutoSync(callback) {
    // תור הסנכרון משוחזר כבר בטעינת הקובץ (ראו בסוף הקובץ) - לא כאן, כדי שקריאות/כתיבות שקורות לפני onload יכבדו אותו.
    // כאן רק משלימים מפתחות שנוספו לתור השמור בינתיים (לא דורסים את מה שכבר בזיכרון).
    const stored = this._loadQueue();
    Object.keys(stored).forEach(k => { if (!Object.prototype.hasOwnProperty.call(this._syncQueue, k)) this._syncQueue[k] = stored[k]; });

    if (this._isRemote() && typeof window !== 'undefined') {
      // כאשר החיבור חוזר - מנסים מיד לרוקן את התור
      window.addEventListener('online', () => { this.flushQueue(); this._notifyStatus(); });
      window.addEventListener('offline', () => { this._notifyStatus(); });
    }
    this._notifyStatus();

    if (!CONFIG.SYNC_INTERVAL_MS || CONFIG.SYNC_INTERVAL_MS <= 0) return;
    // מחזור הרענון תקוע על קריאה איטית (יותר מ-10 שניות): שמירות ממתינות בתור נשלחות בנפרד ולא מחכות לו
    // (flushQueue מגנה על עצמה מפני ריצה כפולה)
    setInterval(() => {
      if (this._syncCycleRunning && Date.now() - (this._syncCycleStartedAt || 0) > 10000) {
        this.flushQueue().catch(e => console.warn('[DataService] flush failed:', e));
      }
    }, Math.max(CONFIG.SYNC_INTERVAL_MS, 2000));
    setInterval(async () => {
      // מחזור שעדיין רץ (שרת איטי) - לא מתחילים מחזור חופף. מחזור שתקוע יותר מדקה (קריאה שלא חזרה) לא חוסם
      // את הסנכרון לנצח: אחרת התור לא היה מתרוקן עד רענון הדף
      if (this._syncCycleRunning) {
        if (Date.now() - (this._syncCycleStartedAt || 0) < 60000) return;
        console.warn('[DataService] sync cycle stuck for over a minute - starting a new one');
      }
      // לשונית מוסתרת (עמוד ברקע) לא צריכה להתרענן בקצב מלא
      if (typeof document !== 'undefined' && document.hidden) {
        if (Date.now() - (this._lastHiddenCycleAt || 0) < 30000) return;
        this._lastHiddenCycleAt = Date.now();
      }
      // השרת מחזיר שגיאות: מאטים את הרענון (עד פי 6) במקום לדפוק עליו בקצב מלא. שליחת שמירות ממתינות רצה בנפרד
      if (this._failedCycles > 1) {
        this._skipCount = (this._skipCount || 0) + 1;
        if (this._skipCount % this._failedCycles !== 0) return;
      }
      this._syncCycleStartedAt = Date.now();
      this._syncCycleRunning = true;
      this._cycleFails = 0;
      try {
        await this.flushQueue();               // דחיפת שינויים ממתינים לשרת
        if (typeof callback === 'function') {
          await callback();                    // משיכה/רענון נתונים
        }
        this._failedCycles = this._cycleFails > 0 ? Math.min((this._failedCycles || 0) + 1, 6) : 0;
      } catch (e) {
        console.warn('[DataService] sync cycle failed:', e);
      } finally {
        this._syncCycleRunning = false;
      }
    }, CONFIG.SYNC_INTERVAL_MS);
  },

  /**
   * העברה חד-פעמית של כל הנתונים שכבר קיימים ב-localStorage של המכשיר/דפדפן הזה לשרת המרוחק
   * (SharePoint/רשת צבאית) שהוגדר כרגע ב-CONFIG.DATA_SOURCE.
   *
   * למה זה נחוץ: לפני שהמערכת עוברת ממצב 'local' לשרת מרכזי, כל הנתונים שנוצרו/נבדקו עד
   * כה קיימים רק ב-localStorage של הדפדפן הנוכחי - הם *לא* עולים לשרת אוטומטית רק בגלל
   * שינוי ההגדרה (DataService.setItem שולח לשרת רק בכתיבות *חדשות* שקורות מרגע המעבר
   * והלאה). מריצים את הפונקציה הזו *פעם אחת*, מאותו הדפדפן שמכיל את הנתונים, מיד אחרי
   * שמשנים את CONFIG.DATA_SOURCE ל-'sharepoint'/'military_net' ופורסים מחדש - למשל דרך
   * קונסולת הדפדפן: DataService.migrateLocalDataToServer()
   *
   * הערה: הפעולה כותבת (overwrite) על השרת רק את המפתחות שקיימים במכשיר הזה - היא לא
   * מוחקת שום דבר שכבר קיים בשרת תחת מפתחות אחרים. אם כמה דפדפנים/מכשירים שונים נוצלו
   * לאורך הבדיקות (לפני המעבר לשרת), יש להריץ את הפונקציה מכל אחד מהם בנפרד כדי שכל
   * הנתונים מכולם יעלו (לא רק מהמכשיר האחרון שהריץ אותה).
   * @returns {Promise<{total:number, ok:number, failed:string[]}>}
   */
  async migrateLocalDataToServer() {
    if (!this._isRemote()) {
      console.warn('[DataService] migrateLocalDataToServer: CONFIG.DATA_SOURCE אינו sharepoint/military_net - אין מה להעביר.');
      return { total: 0, ok: 0, failed: [] };
    }
    // מפתחות מקומיים-בלבד במובהק (העדפות תצוגה של המכשיר/הדפדפן הזה) - אין טעם/משמעות
    // להעלות אותם לשרת המשותף.
    const EXCLUDE_KEYS = new Set([this._syncQueueKey, 'sidebar_collapsed']);
    const keys = Object.keys(localStorage).filter(k => !EXCLUDE_KEYS.has(k) && !k.startsWith('pakadex_warm_'));

    const failed = [];
    let ok = 0;
    for (const key of keys) {
      let data;
      try { data = JSON.parse(localStorage.getItem(key)); }
      catch (e) { data = localStorage.getItem(key); }
      const success = await this._remoteSave(key, data);
      if (success) ok++; else failed.push(key);
    }
    console.info(`[DataService] migrateLocalDataToServer: ${ok}/${keys.length} מפתחות הועלו בהצלחה.`, failed.length ? { failed } : '');
    return { total: keys.length, ok, failed };
  }
};

// שחזור תור הסנכרון מרענון קודם - מיד בטעינה (לא רק ב-startAutoSync שרץ ב-onload): קריאה שמתחילה לפני כן חייבת
// לדעת אילו מפתחות עדיין ממתינים לשרת, וכתיבה שנכשלת לפני כן לא יכולה לקצר את רשימת המפתחות השמורה.
try { DataService._syncQueue = DataService._loadQueue(); } catch (e) { DataService._syncQueue = {}; }
// עותקים מקומיים של קבצי גאנט שנשמרו בעבר מילאו את אחסון הדפדפן - מפנים אותם (קובץ שעוד ממתין לשליחה לשרת נשאר)
try {
  Object.keys(localStorage).filter(k => DataService._isBigKey(k) && !(k in DataService._syncQueue)).forEach(k => localStorage.removeItem(k));
} catch (e) { /* ignore */ }
