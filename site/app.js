// RustGate landing page: language switch, copy buttons and the optional coffee link.
// No network requests, cookies or analytics. Text is set with textContent only.
'use strict';

// ---- Settings: the only values you need to edit ---------------------------
const CONFIG = {
  // GitHub repository shown in every repository link ("owner/name").
  repo: 'piyasak/nginxjk',
  // Your Buy Me a Coffee username (the part after buymeacoffee.com/).
  // While this is empty, every coffee button stays hidden.
  buyMeACoffee: 'JKWEBNGINX',
};
// ----------------------------------------------------------------------------

const TH = {
  'skip': 'ข้ามไปที่เนื้อหา',
  'nav.how': 'ทำงานอย่างไร',
  'nav.features': 'ความสามารถ',
  'nav.start': 'เริ่มใช้งาน',
  'nav.support': 'สนับสนุน',
  'cta.github': 'GitHub',
  'cta.source': 'ดูซอร์สโค้ด',
  'cta.how': 'ดูวิธีการทำงาน',
  'cta.coffee': 'เลี้ยงกาแฟผู้พัฒนา',
  'copy': 'คัดลอก',
  'copied': 'คัดลอกแล้ว',
  'copyFail': 'กดค้างเพื่อคัดลอก',
  'hero.eyebrow': 'โอเพนซอร์ส · ติดตั้งบนเครื่องของคุณเอง · Apache-2.0',
  'hero.title': 'เปิดเว็บไซต์ให้คนเข้าถึงได้ ด้วยการวาดแผนผัง ไม่ต้องเขียนคอนฟิก',
  'hero.lead': 'RustGate คือเกตเวย์และคอนโซลดูแลระบบสำหรับ Docker Swarm แค่บอกว่าพาธไหนไปเซิร์ฟเวอร์ไหน RustGate จะตั้งค่า HTTPS และเส้นทางให้ ขออนุมัติก่อนเปลี่ยนแปลงระบบจริง และแสดงผลเป็นแผนผังที่อัปเดตทันที',
  'hero.hint': 'ต้องการเพียง Docker ที่มี Compose v2 และ openssl ลองก่อนได้ด้วย ./install.sh --demo',
  'strip.1t': 'Apache-2.0',
  'strip.1d': 'ใช้ ดัดแปลง และแจกจ่ายได้ฟรี',
  'strip.2t': 'เซิร์ฟเวอร์ของคุณ',
  'strip.2d': 'ทำงานบนเครื่องของคุณเอง ไม่ต้องสมัครบัญชี ไม่ผูกกับคลาวด์',
  'strip.3t': 'ไม่ติดต่อภายนอกโดยค่าเริ่มต้น',
  'strip.3d': "Let's Encrypt และ webhook ปิดไว้จนกว่าคุณจะเปิดเอง",
  'strip.4t': 'TLS ทนทานต่อควอนตัม',
  'strip.4d': 'ใช้ X25519MLKEM768 ทุกการเชื่อมต่อ',
  'why.title': 'รู้ว่าพาธไหนไปเซิร์ฟเวอร์ไหน ก็พอแล้ว',
  'why.lead': 'ทีมส่วนใหญ่อธิบายสิ่งที่ต้องการได้ในประโยคเดียว เช่น "/shop ไปที่เซิร์ฟเวอร์ร้านค้า ที่เหลือไปที่เว็บไซต์หลัก" แต่การทำให้ได้จริงมักต้องยุ่งกับไฟล์คอนฟิก ใบรับรอง และสคริปต์รีโหลด RustGate เปลี่ยนประโยคนั้นให้เป็นเว็บไซต์ที่ใช้งานได้',
  'why.beforeT': 'ถ้าไม่มี RustGate',
  'why.b1': 'เขียนคอนฟิกพร็อกซีเอง พิมพ์ผิดตัวเดียวระบบก็ล่ม',
  'why.b2': 'ต่ออายุใบรับรองด้วยสคริปต์ที่ใครสักคนเคยเขียนไว้',
  'why.b3': 'การเปลี่ยนแปลงขึ้นระบบจริงทันทีโดยไม่มีใครตรวจ',
  'why.b4': 'ไม่มีใครเห็นภาพรวมทั้งหมดได้ในครั้งเดียว',
  'why.afterT': 'เมื่อใช้ RustGate',
  'why.a1': 'ตัวช่วย 4 ขั้นตอน และแผนผังที่ลากวางได้',
  'why.a2': 'HTTPS อัตโนมัติ หรืออัปโหลดใบรับรองของคุณเอง',
  'why.a3': 'ปุ่มเผยแพร่ปุ่มเดียว ระบบจริงต้องรอการอนุมัติก่อน',
  'why.a4': 'ทุกการเปลี่ยนแปลงมีเวอร์ชัน มีบันทึก และย้อนกลับได้',
  'how.title': 'ทำงานอย่างไร',
  'how.lead': 'สี่ขั้นตอน แผนผังด้านขวาอัปเดตตามที่คุณพิมพ์ จึงเห็นผลลัพธ์ก่อนเผยแพร่จริง',
  'how.s1t': 'ที่อยู่เว็บไซต์',
  'how.s1d': 'พิมพ์โดเมนที่ผู้ใช้จะเข้า เช่น shop.example.com',
  'how.s2t': 'HTTPS',
  'how.s2d': "เลือกแบบอัตโนมัติ (Let's Encrypt) อัปโหลดใบรับรอง หรือเพิ่มภายหลัง",
  'how.s3t': 'ส่งคำขอไปที่ไหน',
  'how.s3d': 'เพิ่มพาธและเซิร์ฟเวอร์ปลายทางของแต่ละพาธ RustGate ตรวจแผนให้ระหว่างที่คุณพิมพ์',
  'how.s4t': 'ตรวจทานและเผยแพร่',
  'how.s4d': 'ตรวจสรุปแล้วกดเผยแพร่ หากเป็นระบบจริง ผู้อนุมัติต้องยืนยันก่อน',
  'how.caption': 'เผยแพร่ไปแล้ว? เปิด "แก้ไขบนแผนผัง" แล้วลากพาธไปยังเซิร์ฟเวอร์อื่นได้เลย',
  'feat.title': 'ครบทุกอย่างที่ประตูหน้าของ Swarm ขนาดเล็กต้องมี',
  'feat.1t': 'ตัวช่วยสร้างเว็บไซต์และแผนผัง',
  'feat.1d': 'ผู้เข้าชม → โดเมน → พาธ → เซิร์ฟเวอร์ วาดให้เห็นทันทีระหว่างสร้าง',
  'feat.2t': 'HTTPS อัตโนมัติ',
  'feat.2d': "ใช้ Let's Encrypt ผ่าน ACME พร้อมต่ออายุ หรือใช้ใบรับรองของคุณเอง",
  'feat.3t': 'เปลี่ยนระบบจริงอย่างปลอดภัย',
  'feat.3d': 'สแนปช็อตแบบมีเวอร์ชัน การอนุมัติ ตัวจำลองคำขอ และย้อนกลับได้ในคลิกเดียว',
  'feat.4t': 'TLS ทนทานต่อควอนตัม',
  'feat.4d': 'แลกเปลี่ยนกุญแจแบบไฮบริด ML-KEM-768 การเชื่อมต่อภายในไม่ยอมรับแบบที่อ่อนกว่า',
  'feat.5t': 'ดูแล Swarm',
  'feat.5d': 'ดูรายการ ปรับขนาด drain และ rollout ผ่านเอเจนต์ที่เชื่อมต่อด้วย mutual TLS',
  'feat.6t': 'การแจ้งเตือนความปลอดภัย',
  'feat.6d': 'เหตุการณ์จาก Falco กลายเป็นเหตุการณ์ความปลอดภัย พร้อมกฎ แผนผังระบบ และการแจ้งเตือน',
  'feat.7t': 'นำเข้าจาก nginx',
  'feat.7d': 'อัปโหลดคอนฟิก nginx ที่มีอยู่ แล้วดูแต่ละไซต์เป็นแผนผังจากขาเข้าไปขาออก',
  'feat.8t': 'ติดตั้งด้วยคำสั่งเดียว',
  'feat.8d': './install.sh สร้างความลับ สร้างอิมเมจ และเริ่มระบบให้',
  'feat.9t': 'สิทธิ์และบันทึกการใช้งาน',
  'feat.9d': 'บทบาท viewer, developer, operator, analyst และ administrator ทุกการกระทำถูกบันทึกไว้',
  'feat.10t': 'ภาษาไทยและอังกฤษ',
  'feat.10d': 'หน้าจอเว็บไซต์สลับภาษาได้ในคลิกเดียว',
  'feat.freeBadge': 'ฟรี',
  'feat.free': 'ทุกความสามารถในหน้านี้ใช้ได้ฟรีและเป็นโอเพนซอร์สภายใต้สัญญาอนุญาต Apache-2.0',
  'tour.title': 'ตัวอย่างหน้าจอ',
  'tour.list': 'ดูทุกเว็บไซต์และสถานะได้ในหน้าเดียว',
  'tour.https': 'เลือกวิธีรับ HTTPS',
  'tour.thai': 'หน้าจอเดียวกันในภาษาไทย',
  'tour.import': 'คอนฟิก nginx ที่นำเข้า แสดงเป็นแผนผังขาเข้าไปขาออก',
  'start.title': 'เริ่มใช้งาน',
  'start.lead': 'ต้องมีเครื่อง Linux ที่ติดตั้ง Docker (Compose v2) และ openssl ไม่ต้องติดตั้ง Rust, Node หรือ PostgreSQL บนเครื่อง',
  'start.s1': 'ลองเดโมก่อน ข้อมูลเดโมมีป้ายกำกับชัดเจน และใช้เซิร์ฟเวอร์จำลองเท่านั้น',
  'start.s2': 'ติดตั้งใช้งานจริง ตัวติดตั้งจะสร้างความลับ สร้างอิมเมจ เริ่มระบบ และให้คุณสร้างผู้ดูแลระบบคนแรก',
  'start.s3': 'เปิดคอนโซล เลือก "เว็บไซต์" แล้วกด "เพิ่มเว็บไซต์" และทำตามสี่ขั้นตอน',
  'start.more': 'คู่มือติดตั้งฉบับเต็ม การอัปเกรด และการสำรองข้อมูล →',
  'status.title': 'สถานะของโครงการ',
  'status.lead': 'RustGate อยู่ในขั้นทดลองใช้งานนำร่อง เราขอบอกตรง ๆ ว่าอะไรยังไม่ได้พิสูจน์ ดีกว่าให้คุณเจอเองภายหลัง',
  'status.doneT': 'ตรวจทุกครั้งที่มีการเปลี่ยนแปลง',
  'status.d1': 'ทดสอบหน่วยและทดสอบการทำงานร่วมกันของ Rust กับ PostgreSQL จริง',
  'status.d2': 'ทดสอบหน่วยของหน้าเว็บ และทดสอบผ่านเบราว์เซอร์สำหรับขั้นตอนหลัก',
  'status.d3': 'ตรวจรูปแบบโค้ด lint ตรวจ OpenAPI และซ้อมกู้คืนข้อมูลสำรอง',
  'status.openT': 'ยังไม่ได้พิสูจน์',
  'status.o1': "การทดสอบบนคลัสเตอร์หลายเครื่องจริง พร้อม Let's Encrypt สาธารณะ",
  'status.o2': 'การตรวจสอบความปลอดภัยโดยผู้เชี่ยวชาญอิสระ',
  'status.o3': 'เครื่อง macOS (ทดสอบแล้วบน Linux x86_64)',
  'status.more': 'อ่านสถานะและหลักฐานการทดสอบฉบับเต็ม →',
  'oss.title': 'พัฒนาแบบเปิดเผย',
  'oss.lead': 'RustGate ใช้สัญญาอนุญาต Apache-2.0 นำไปใช้ในงาน ดัดแปลง และแบ่งปันได้ ยินดีรับความช่วยเหลือทุกขนาด',
  'oss.1t': 'แจ้งปัญหา',
  'oss.1d': 'เจออะไรที่สับสนหรือใช้ไม่ได้? เปิด issue ได้เลย มีภาพหน้าจอยิ่งดี',
  'oss.2t': 'ส่งการแก้ไข',
  'oss.2d': 'Pull request ผ่านการทดสอบชุดเดียวกับการเปลี่ยนแปลงอื่นทุกครั้ง',
  'oss.3t': 'ทดสอบในแล็บ',
  'oss.3d': 'ทำตามคู่มือแล็บบนเซิร์ฟเวอร์ทดลองของคุณเอง แล้วแบ่งปันผลลัพธ์',
  'support.title': 'สนับสนุนโครงการ',
  'support.lead': 'RustGate ใช้ฟรีและจะฟรีตลอดไป ถ้าช่วยประหยัดเวลาของคุณได้ คุณช่วยให้โครงการได้รับการดูแลต่อไปได้',
  'support.star': 'กดดาวบน GitHub',
  'support.note': 'ดาวช่วยให้คนอื่นค้นพบโครงการ การเลี้ยงกาแฟเป็นทางเลือก และไม่ใช่การซื้อบริการหรือฟีเจอร์',
  'foot.license': 'ใช้สัญญาอนุญาต Apache-2.0',
  'foot.licenseLink': 'สัญญาอนุญาต',
  'foot.threat': 'แบบจำลองภัยคุกคาม',
  'foot.privacy': 'หน้านี้ไม่ใช้คุกกี้ ระบบวิเคราะห์ หรือสคริปต์จากภายนอก ภาษาที่คุณเลือกเก็บไว้ในเบราว์เซอร์ของคุณเท่านั้น',
  'alt.wizard': 'ตัวช่วยสร้างเว็บไซต์: ฟอร์มด้านซ้าย และแผนผังด้านขวาแสดงผู้เข้าชม โดเมน พาธ และเซิร์ฟเวอร์',
  'alt.editor': 'แก้ไขบนแผนผัง: ลากพาธไปยังเซิร์ฟเวอร์อื่นเพื่อเปลี่ยนปลายทางของคำขอ',
  'alt.list': 'รายการเว็บไซต์พร้อมสถานะ HTTPS และสถานะการเผยแพร่',
  'alt.https': 'ขั้นตอน HTTPS พร้อมตัวเลือกอัตโนมัติ อัปโหลด และเพิ่มภายหลัง',
  'alt.thai': 'หน้าจอเว็บไซต์ในภาษาไทย',
  'alt.import': 'คอนฟิก nginx ที่นำเข้า แสดงเป็นแผนผังจากคำขอขาเข้าไปยังกลุ่มเซิร์ฟเวอร์ขาออก',
};

const TH_TITLE = 'RustGate: เปิดเว็บไซต์ด้วยการวาดแผนผัง';
const LANG_KEY = 'rustgate-site-lang';
const EN = {}; // filled from the page itself, so English lives only in index.html
const EN_EXTRA = { copied: 'Copied', copyFail: 'Press and hold to copy' };
let enTitle = '';
let lang = 'en';

function t(key) {
  return (lang === 'th' ? TH[key] : (EN[key] ?? EN_EXTRA[key])) ?? EN[key] ?? key;
}

function captureEnglish() {
  enTitle = document.title;
  for (const el of document.querySelectorAll('[data-i18n]')) EN[el.dataset.i18n] ??= el.textContent;
  for (const el of document.querySelectorAll('[data-i18n-alt]')) EN[el.dataset.i18nAlt] ??= el.getAttribute('alt');
}

function applyLang(next) {
  lang = next === 'th' ? 'th' : 'en';
  document.documentElement.lang = lang;
  document.title = lang === 'th' ? TH_TITLE : enTitle;
  for (const el of document.querySelectorAll('[data-i18n]')) el.textContent = t(el.dataset.i18n);
  for (const el of document.querySelectorAll('[data-i18n-alt]')) el.setAttribute('alt', t(el.dataset.i18nAlt));
  for (const b of document.querySelectorAll('[data-lang]')) b.setAttribute('aria-pressed', String(b.dataset.lang === lang));
  try { localStorage.setItem(LANG_KEY, lang); } catch { /* storage may be blocked; the switch still works */ }
}

function initialLang() {
  try {
    const saved = localStorage.getItem(LANG_KEY);
    if (saved === 'en' || saved === 'th') return saved;
  } catch { /* ignore */ }
  const prefs = navigator.languages ?? [navigator.language ?? 'en'];
  return prefs.some((l) => String(l).toLowerCase().startsWith('th')) ? 'th' : 'en';
}

function applyLinks() {
  const repoOk = /^[A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}$/.test(CONFIG.repo);
  if (repoOk) {
    const base = `https://github.com/${CONFIG.repo}`;
    for (const a of document.querySelectorAll('a.js-repo')) a.href = base;
    for (const a of document.querySelectorAll('a.js-repo-path')) a.href = base + (a.dataset.path ?? '');
    for (const c of document.querySelectorAll('code[id^="install"], code#cmd-demo')) {
      c.textContent = c.textContent.replace(/https:\/\/github\.com\/[^ ]+\.git/, `${base}.git`);
    }
  }
  // The coffee buttons appear only for a plausible username, so a blank or
  // mistyped setting never produces a broken or redirected link.
  const user = String(CONFIG.buyMeACoffee ?? '').trim();
  const ok = /^[A-Za-z0-9_-]{1,64}$/.test(user);
  for (const a of document.querySelectorAll('a.js-coffee')) {
    if (ok) {
      a.href = `https://www.buymeacoffee.com/${user}`;
      a.rel = 'noopener';
      a.hidden = false;
    } else {
      a.hidden = true;
      a.removeAttribute('href');
    }
  }
}

async function copyText(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.append(area);
  area.select();
  const ok = document.execCommand('copy');
  area.remove();
  if (!ok) throw new Error('copy failed');
}

function initCopy() {
  for (const btn of document.querySelectorAll('button[data-copy]')) {
    btn.addEventListener('click', async () => {
      const src = document.getElementById(btn.dataset.copy);
      if (!src) return;
      let key = 'copied';
      try { await copyText(src.textContent); } catch { key = 'copyFail'; }
      btn.textContent = t(key);
      setTimeout(() => { btn.textContent = t('copy'); }, 1800);
    });
  }
}

document.addEventListener('DOMContentLoaded', () => {
  captureEnglish();
  applyLinks();
  initCopy();
  for (const b of document.querySelectorAll('[data-lang]')) b.addEventListener('click', () => applyLang(b.dataset.lang));
  applyLang(initialLang());
});
