// Thai / English for the beginner Websites flow (WS-03). The rest of the console is English.
// No dependency: a reactive language ref, a flat dictionary and `{name}` placeholders.
import { ref } from 'vue'

export type Lang = 'en' | 'th'
const KEY = 'rustgate.lang'

function initial(): Lang {
  try {
    const saved = localStorage.getItem(KEY)
    if (saved === 'en' || saved === 'th') return saved
  } catch {
    // storage may be unavailable (private mode): fall through
  }
  return typeof navigator !== 'undefined' && navigator.language?.toLowerCase().startsWith('th') ? 'th' : 'en'
}

export const lang = ref<Lang>(initial())

export function setLang(l: Lang): void {
  lang.value = l
  try {
    localStorage.setItem(KEY, l)
  } catch {
    // ignore
  }
}

type Dict = Record<string, string>

const en: Dict = {
  'nav.websites': 'Websites',
  'lang.switch': 'ภาษาไทย',
  'sites.title': 'Websites',
  'sites.intro': 'Each website is a domain name. Requests to a path are sent to your servers. Changes are saved as drafts and start working when you press Go live.',
  'sites.add': 'Add a website',
  'sites.empty': 'No websites yet. Add your first one: it takes four short steps.',
  'sites.edit': 'Edit on map',
  'sites.delete': 'Remove',
  'sites.delete.confirm': 'Remove {host}? It keeps working until the next Go live.',
  'sites.status.live': 'Live',
  'sites.status.changed': 'Changed — not live yet',
  'sites.status.draft': 'Not live yet',
  'sites.pending_removals': 'Removed but still live until Go live: {hosts}',
  'sites.paths': '{n} path(s)',
  'sites.https.on': 'HTTPS',
  'sites.https.off': 'HTTP only',
  'sites.https.only': 'HTTPS only',

  'golive.button': 'Go live',
  'golive.busy': 'Going live…',
  'golive.hint': 'Publishes all saved drafts on this gateway.',
  'golive.done': 'Done. Your changes are live.',
  'golive.approval': 'Sent for approval: this is a production gateway. An approver must approve it before it goes live.',
  'golive.forbidden': 'Your changes are saved. Ask an operator to press Go live (your role can save drafts but not publish).',
  'golive.invalid': 'Some settings must be fixed before going live: {issues}',
  'golive.failed': 'Going live failed: {error}',
  'golive.nothing': 'Everything is already live.',
  'golive.open_change': 'Open the change',

  'wizard.title': 'Add a website',
  'wizard.edit_title': 'Change {host}',
  'wizard.step': 'Step {n} of 4',
  'wizard.s1': 'Address',
  'wizard.s2': 'HTTPS',
  'wizard.s3': 'Where requests go',
  'wizard.s4': 'Review',
  'wizard.next': 'Next',
  'wizard.back': 'Back',
  'wizard.save': 'Save',
  'wizard.save_golive': 'Save and go live',
  'wizard.saved': 'Saved as a draft.',
  'wizard.cancel': 'Cancel',

  's1.label': 'Domain name of the website',
  's1.help': 'The name people type in the browser, for example shop.example.com. Its DNS record must point to this gateway.',
  's1.placeholder': 'shop.example.com',

  's2.label': 'How should the website use HTTPS (the padlock)?',
  's2.auto': 'Automatic (recommended)',
  's2.auto.help': 'RustGate gets a free certificate from {ca} and renews it. Needs the domain to point here and port 80 open.',
  's2.auto.off': 'Automatic HTTPS is not set up on this server. Ask an administrator, or upload a certificate.',
  's2.auto.terms': 'An administrator must first accept the terms of {ca} in Settings.',
  's2.auto.staging': 'Test mode: browsers will not trust these certificates.',
  's2.upload': 'I have a certificate file',
  's2.upload.help': 'Upload the certificate (.crt / .pem, with the chain) and its private key (.key).',
  's2.existing': 'Use a certificate already here',
  's2.none': 'Not now (HTTP only)',
  's2.none.help': 'Visitors see “Not secure”. You can add HTTPS later.',
  's2.redirect': 'Send all visitors to HTTPS',
  's2.cert_file': 'Certificate file',
  's2.key_file': 'Private key file',
  's2.upload_button': 'Upload certificate',
  's2.uploaded': 'Certificate uploaded: valid until {date}.',
  's2.request': 'Get certificate now',
  's2.requesting': 'Requesting certificate… ({step})',
  's2.issued': 'Certificate issued: valid until {date}.',
  's2.no_permission': 'Your role cannot manage certificates. Choose “Not now” and ask an operator to add HTTPS.',
  's2.choose_cert': 'Choose a certificate',

  's3.help': 'For each path, list the servers that answer it. “/” means everything not matched by a longer path.',
  's3.path': 'Path',
  's3.servers': 'Servers',
  's3.server_placeholder': 'http://10.0.0.5:8080',
  's3.add_server': 'Add server',
  's3.add_path': 'Add a path',
  's3.remove': 'Remove',
  's3.strip': 'Remove the path before sending (/api/users → /users)',
  's3.websocket': 'Allow WebSockets',
  's3.approve': 'Approve {network}',
  's3.approve.help': 'As an administrator you can allow the gateway to reach this network.',
  's3.approved': 'Approved {network}.',

  's4.summary': 'Visitors open {scheme}://{host}. Here is where their requests go:',
  's4.drafts': 'Saving creates drafts. Nothing changes for visitors until Go live.',

  'check.ok': 'Looks good.',
  'check.running': 'Checking…',

  'map.visitors': 'Visitors',
  'map.servers': 'Servers',
  'map.health.healthy': 'healthy',
  'map.health.degraded': 'some servers down',
  'map.health.down': 'down',
  'map.health.unknown': 'no data yet',
  'map.blocked': 'needs approval',
  'map.drop_here': 'Drop a server here',

  'editor.title': 'Edit {host}',
  'editor.palette': 'Drag onto the map',
  'editor.new_path': 'New path',
  'editor.new_server': 'New server',
  'editor.inspector': 'Selected',
  'editor.select_hint': 'Click a box on the map to change it. Drag a server onto another path to move it.',
  'editor.domain': 'Domain',
  'editor.unsaved': 'Unsaved changes',
  'editor.changed_elsewhere': 'Someone else changed this website. Reload to see their version.',
  'editor.reload': 'Reload',
  'editor.server_prompt': 'Server address',
}

const th: Dict = {
  'nav.websites': 'เว็บไซต์',
  'lang.switch': 'English',
  'sites.title': 'เว็บไซต์',
  'sites.intro': 'แต่ละเว็บไซต์คือชื่อโดเมนหนึ่งชื่อ คำขอที่เข้ามาตามพาธจะถูกส่งต่อไปยังเซิร์ฟเวอร์ของคุณ การแก้ไขจะถูกบันทึกเป็นฉบับร่าง และจะเริ่มใช้งานจริงเมื่อกด “เปิดใช้งานจริง”',
  'sites.add': 'เพิ่มเว็บไซต์',
  'sites.empty': 'ยังไม่มีเว็บไซต์ เริ่มเพิ่มเว็บไซต์แรกได้เลย ใช้เพียง 4 ขั้นตอนสั้น ๆ',
  'sites.edit': 'แก้ไขบนแผนผัง',
  'sites.delete': 'ลบ',
  'sites.delete.confirm': 'ลบ {host} ใช่ไหม? เว็บไซต์จะยังทำงานอยู่จนกว่าจะกด “เปิดใช้งานจริง” ครั้งถัดไป',
  'sites.status.live': 'ใช้งานจริงแล้ว',
  'sites.status.changed': 'มีการแก้ไข ยังไม่เปิดใช้งาน',
  'sites.status.draft': 'ยังไม่เปิดใช้งาน',
  'sites.pending_removals': 'ลบแล้วแต่ยังทำงานอยู่จนกว่าจะกดเปิดใช้งานจริง: {hosts}',
  'sites.paths': '{n} พาธ',
  'sites.https.on': 'HTTPS',
  'sites.https.off': 'HTTP เท่านั้น',
  'sites.https.only': 'บังคับ HTTPS',

  'golive.button': 'เปิดใช้งานจริง',
  'golive.busy': 'กำลังเปิดใช้งาน…',
  'golive.hint': 'จะเผยแพร่ฉบับร่างทั้งหมดที่บันทึกไว้บนเกตเวย์นี้',
  'golive.done': 'เรียบร้อย การเปลี่ยนแปลงใช้งานจริงแล้ว',
  'golive.approval': 'ส่งขออนุมัติแล้ว เนื่องจากเป็นเกตเวย์ Production ต้องมีผู้อนุมัติก่อนจึงจะใช้งานจริง',
  'golive.forbidden': 'บันทึกการเปลี่ยนแปลงแล้ว กรุณาให้ Operator เป็นผู้กด “เปิดใช้งานจริง” (สิทธิ์ของคุณบันทึกฉบับร่างได้ แต่เผยแพร่ไม่ได้)',
  'golive.invalid': 'ต้องแก้ไขการตั้งค่าบางอย่างก่อนเปิดใช้งาน: {issues}',
  'golive.failed': 'เปิดใช้งานไม่สำเร็จ: {error}',
  'golive.nothing': 'ทุกอย่างใช้งานจริงอยู่แล้ว',
  'golive.open_change': 'เปิดดูรายการเปลี่ยนแปลง',

  'wizard.title': 'เพิ่มเว็บไซต์',
  'wizard.edit_title': 'แก้ไข {host}',
  'wizard.step': 'ขั้นตอนที่ {n} จาก 4',
  'wizard.s1': 'ที่อยู่เว็บไซต์',
  'wizard.s2': 'HTTPS',
  'wizard.s3': 'ส่งคำขอไปที่ไหน',
  'wizard.s4': 'ตรวจทาน',
  'wizard.next': 'ถัดไป',
  'wizard.back': 'ย้อนกลับ',
  'wizard.save': 'บันทึก',
  'wizard.save_golive': 'บันทึกและเปิดใช้งานจริง',
  'wizard.saved': 'บันทึกเป็นฉบับร่างแล้ว',
  'wizard.cancel': 'ยกเลิก',

  's1.label': 'ชื่อโดเมนของเว็บไซต์',
  's1.help': 'ชื่อที่ผู้ใช้พิมพ์ในเบราว์เซอร์ เช่น shop.example.com และต้องตั้งค่า DNS ให้ชี้มาที่เกตเวย์นี้',
  's1.placeholder': 'shop.example.com',

  's2.label': 'ต้องการใช้ HTTPS (รูปแม่กุญแจ) แบบไหน?',
  's2.auto': 'อัตโนมัติ (แนะนำ)',
  's2.auto.help': 'RustGate จะขอใบรับรองฟรีจาก {ca} และต่ออายุให้เอง ต้องตั้งโดเมนให้ชี้มาที่นี่และเปิดพอร์ต 80',
  's2.auto.off': 'เซิร์ฟเวอร์นี้ยังไม่ได้ตั้งค่า HTTPS อัตโนมัติ กรุณาติดต่อผู้ดูแลระบบ หรืออัปโหลดใบรับรองเอง',
  's2.auto.terms': 'ผู้ดูแลระบบต้องยอมรับข้อตกลงของ {ca} ในหน้า Settings ก่อน',
  's2.auto.staging': 'โหมดทดสอบ: เบราว์เซอร์จะไม่เชื่อถือใบรับรองเหล่านี้',
  's2.upload': 'มีไฟล์ใบรับรองอยู่แล้ว',
  's2.upload.help': 'อัปโหลดไฟล์ใบรับรอง (.crt / .pem พร้อม chain) และไฟล์กุญแจส่วนตัว (.key)',
  's2.existing': 'ใช้ใบรับรองที่มีอยู่ในระบบ',
  's2.none': 'ยังไม่ใช้ตอนนี้ (HTTP เท่านั้น)',
  's2.none.help': 'ผู้เข้าชมจะเห็นคำว่า “ไม่ปลอดภัย” สามารถเพิ่ม HTTPS ภายหลังได้',
  's2.redirect': 'ส่งผู้เข้าชมทั้งหมดไปที่ HTTPS',
  's2.cert_file': 'ไฟล์ใบรับรอง',
  's2.key_file': 'ไฟล์กุญแจส่วนตัว',
  's2.upload_button': 'อัปโหลดใบรับรอง',
  's2.uploaded': 'อัปโหลดใบรับรองแล้ว ใช้ได้ถึง {date}',
  's2.request': 'ขอใบรับรองตอนนี้',
  's2.requesting': 'กำลังขอใบรับรอง… ({step})',
  's2.issued': 'ได้รับใบรับรองแล้ว ใช้ได้ถึง {date}',
  's2.no_permission': 'สิทธิ์ของคุณจัดการใบรับรองไม่ได้ เลือก “ยังไม่ใช้ตอนนี้” แล้วให้ Operator เพิ่ม HTTPS ภายหลัง',
  's2.choose_cert': 'เลือกใบรับรอง',

  's3.help': 'กำหนดเซิร์ฟเวอร์ที่ตอบแต่ละพาธ “/” หมายถึงทุกคำขอที่ไม่ตรงกับพาธที่ยาวกว่า',
  's3.path': 'พาธ',
  's3.servers': 'เซิร์ฟเวอร์',
  's3.server_placeholder': 'http://10.0.0.5:8080',
  's3.add_server': 'เพิ่มเซิร์ฟเวอร์',
  's3.add_path': 'เพิ่มพาธ',
  's3.remove': 'ลบ',
  's3.strip': 'ตัดพาธออกก่อนส่งต่อ (/api/users → /users)',
  's3.websocket': 'อนุญาต WebSocket',
  's3.approve': 'อนุมัติ {network}',
  's3.approve.help': 'ในฐานะผู้ดูแลระบบ คุณอนุญาตให้เกตเวย์เชื่อมต่อเครือข่ายนี้ได้',
  's3.approved': 'อนุมัติ {network} แล้ว',

  's4.summary': 'ผู้เข้าชมเปิด {scheme}://{host} และคำขอจะถูกส่งไปดังนี้:',
  's4.drafts': 'การบันทึกจะสร้างฉบับร่าง ผู้เข้าชมจะยังไม่เห็นการเปลี่ยนแปลงจนกว่าจะกด “เปิดใช้งานจริง”',

  'check.ok': 'ข้อมูลถูกต้อง',
  'check.running': 'กำลังตรวจสอบ…',

  'map.visitors': 'ผู้เข้าชม',
  'map.servers': 'เซิร์ฟเวอร์',
  'map.health.healthy': 'ปกติ',
  'map.health.degraded': 'บางเซิร์ฟเวอร์ล่ม',
  'map.health.down': 'ล่ม',
  'map.health.unknown': 'ยังไม่มีข้อมูล',
  'map.blocked': 'รออนุมัติเครือข่าย',
  'map.drop_here': 'ลากเซิร์ฟเวอร์มาวางที่นี่',

  'editor.title': 'แก้ไข {host}',
  'editor.palette': 'ลากไปวางบนแผนผัง',
  'editor.new_path': 'พาธใหม่',
  'editor.new_server': 'เซิร์ฟเวอร์ใหม่',
  'editor.inspector': 'รายการที่เลือก',
  'editor.select_hint': 'คลิกกล่องบนแผนผังเพื่อแก้ไข ลากเซิร์ฟเวอร์ไปวางที่พาธอื่นเพื่อย้าย',
  'editor.domain': 'โดเมน',
  'editor.unsaved': 'มีการแก้ไขที่ยังไม่บันทึก',
  'editor.changed_elsewhere': 'มีผู้อื่นแก้ไขเว็บไซต์นี้ กรุณาโหลดใหม่เพื่อดูฉบับล่าสุด',
  'editor.reload': 'โหลดใหม่',
  'editor.server_prompt': 'ที่อยู่เซิร์ฟเวอร์',
}

/// Issue codes from /api/v1/sites (SiteIssue.code) with `{param}` placeholders.
const issuesEn: Dict = {
  host_invalid: '“{value}” is not a valid domain name.',
  host_has_path: 'Enter only the domain name, without a path.',
  host_has_port: 'Enter the domain name without a port.',
  no_paths: 'Add at least one path.',
  https_needs_certificate: 'HTTPS-only needs a certificate.',
  path_repeated: 'The same path is listed twice.',
  prefix_invalid: '“{value}” is not a valid path. Paths start with /.',
  prefix_duplicate: 'The path {prefix} is already used.',
  servers_empty: 'Add at least one server.',
  server_invalid: '“{value}” is not a server address. Use an address and port, for example 10.0.0.5:8080.',
  server_has_path: 'Write the server without a path, for example http://10.0.0.5:8080.',
  server_scheme: 'Only http:// and https:// servers are supported.',
  servers_mixed_scheme: 'Servers of one path must all use http:// or all use https://.',
  site_exists: 'A website for {host} already exists. Open it from the list to change it.',
  digest_required: 'Reload the website before renaming it.',
  path_unknown: 'This path no longer exists. Reload the website.',
  pool_unknown: 'Unknown server group.',
  certificate_unknown: 'Unknown certificate.',
  certificate_wrong_host: 'This certificate is for {names}, not {host}.',
  certificate_expired: 'The certificate has expired.',
  certificate_expiring: 'The certificate expires in {days} days.',
  server_needs_approval: '{address} is not in an approved network yet. An administrator must approve {network} before going live.',
  server_forbidden: 'The gateway never sends traffic to {address} ({reason}).',
  acme_unreachable: 'The certificate authority could not reach this gateway for {hosts}. Check that the domain points here and port 80 is open.',
  acme_rate_limited: 'The certificate authority is limiting requests. Try again later.',
  acme_name_rejected: 'The certificate authority will not issue for this name.',
  acme_gateway_unavailable: 'The gateway did not respond. Check that the proxy is running.',
  acme_failed: 'The certificate could not be issued.',
}

const issuesTh: Dict = {
  host_invalid: '“{value}” ไม่ใช่ชื่อโดเมนที่ถูกต้อง',
  host_has_path: 'กรอกเฉพาะชื่อโดเมน ไม่ต้องมีพาธ',
  host_has_port: 'กรอกชื่อโดเมนโดยไม่ต้องระบุพอร์ต',
  no_paths: 'ต้องมีอย่างน้อยหนึ่งพาธ',
  https_needs_certificate: 'การบังคับ HTTPS ต้องมีใบรับรอง',
  path_repeated: 'มีพาธเดียวกันซ้ำสองครั้ง',
  prefix_invalid: '“{value}” ไม่ใช่พาธที่ถูกต้อง พาธต้องขึ้นต้นด้วย /',
  prefix_duplicate: 'พาธ {prefix} ถูกใช้ไปแล้ว',
  servers_empty: 'ต้องมีอย่างน้อยหนึ่งเซิร์ฟเวอร์',
  server_invalid: '“{value}” ไม่ใช่ที่อยู่เซิร์ฟเวอร์ ให้ใส่ที่อยู่และพอร์ต เช่น 10.0.0.5:8080',
  server_has_path: 'ใส่ที่อยู่เซิร์ฟเวอร์โดยไม่ต้องมีพาธ เช่น http://10.0.0.5:8080',
  server_scheme: 'รองรับเฉพาะเซิร์ฟเวอร์ http:// และ https://',
  servers_mixed_scheme: 'เซิร์ฟเวอร์ในพาธเดียวกันต้องเป็น http:// ทั้งหมด หรือ https:// ทั้งหมด',
  site_exists: 'มีเว็บไซต์ {host} อยู่แล้ว เปิดจากรายการเพื่อแก้ไข',
  digest_required: 'โหลดเว็บไซต์ใหม่ก่อนเปลี่ยนชื่อ',
  path_unknown: 'พาธนี้ไม่มีอยู่แล้ว กรุณาโหลดเว็บไซต์ใหม่',
  pool_unknown: 'ไม่พบกลุ่มเซิร์ฟเวอร์',
  certificate_unknown: 'ไม่พบใบรับรอง',
  certificate_wrong_host: 'ใบรับรองนี้ออกให้ {names} ไม่ใช่ {host}',
  certificate_expired: 'ใบรับรองหมดอายุแล้ว',
  certificate_expiring: 'ใบรับรองจะหมดอายุใน {days} วัน',
  server_needs_approval: '{address} ยังไม่อยู่ในเครือข่ายที่อนุมัติ ผู้ดูแลระบบต้องอนุมัติ {network} ก่อนเปิดใช้งานจริง',
  server_forbidden: 'เกตเวย์จะไม่ส่งข้อมูลไปที่ {address} ({reason})',
  acme_unreachable: 'ผู้ออกใบรับรองเข้าถึงเกตเวย์นี้สำหรับ {hosts} ไม่ได้ ตรวจสอบว่าโดเมนชี้มาที่นี่และเปิดพอร์ต 80',
  acme_rate_limited: 'ผู้ออกใบรับรองจำกัดจำนวนคำขอ กรุณาลองใหม่ภายหลัง',
  acme_name_rejected: 'ผู้ออกใบรับรองไม่ออกใบรับรองให้ชื่อนี้',
  acme_gateway_unavailable: 'เกตเวย์ไม่ตอบสนอง ตรวจสอบว่า proxy ทำงานอยู่',
  acme_failed: 'ไม่สามารถออกใบรับรองได้',
}

const dicts: Record<Lang, Dict> = { en, th }
const issueDicts: Record<Lang, Dict> = { en: issuesEn, th: issuesTh }

export function fill(template: string, params: Record<string, string | number | undefined> = {}): string {
  return template.replace(/\{(\w+)\}/g, (m, k: string) => (params[k] !== undefined ? String(params[k]) : m))
}

/// Translate a UI key. Missing Thai entries fall back to English, then to the key.
export function t(key: string, params: Record<string, string | number | undefined> = {}): string {
  return fill(dicts[lang.value][key] ?? en[key] ?? key, params)
}

export interface CodedIssue {
  code: string
  message: string
  params?: Record<string, string>
}

/// Text for a coded API issue; unknown codes keep the server's English message.
export function issueText(issue: CodedIssue): string {
  const tpl = issueDicts[lang.value][issue.code] ?? (lang.value === 'en' ? undefined : issuesEn[issue.code])
  return tpl ? fill(tpl, issue.params ?? {}) : issue.message
}

export function hasMessage(key: string, l: Lang): boolean {
  return key in dicts[l]
}

export const messageKeys = (l: Lang): string[] => Object.keys(dicts[l])
export const issueKeys = (l: Lang): string[] => Object.keys(issueDicts[l])
