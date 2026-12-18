import postgres from './node_modules/postgres/index.js';
import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const SESSION_SECRET = process.env.SESSION_SECRET || '';
const TOKEN_ENCRYPTION_KEY = process.env.TOKEN_ENCRYPTION_KEY || '';
const ALLOWED_ORIGINS = new Set([...((process.env.ALLOWED_ORIGINS || 'https://merekwi.github.io').split(',').map(x => x.trim()).filter(Boolean)), 'https://6b254aea9192d7fc2e7b.appwrite.network']);
function isAllowedOrigin(origin) { return ALLOWED_ORIGINS.has(origin) || /^https:\/\/[a-z0-9-]+\.appwrite\.network$/.test(origin); }
const sql = postgres(process.env.DATABASE_URL, { max: 3, idle_timeout: 20, connect_timeout: 10, prepare: false });
let schemaPromise;

function corsHeaders(origin) {
  const allowed = origin && isAllowedOrigin(origin) ? origin : 'https://merekwi.github.io';
  return {
    'Access-Control-Allow-Origin': allowed,
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}
function json(data, status = 200, origin = '') {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...corsHeaders(origin) } });
}
function readJson(request) {
  return request.json().catch(() => ({}));
}
function assertEnv() {
  if (!SESSION_SECRET || !/^[a-f0-9]{64}$/i.test(TOKEN_ENCRYPTION_KEY)) {
    throw new Error('Backend secrets are not configured');
  }
}
async function ensureSchema() {
  if (!schemaPromise) schemaPromise = (async () => {
    await sql`CREATE TABLE IF NOT EXISTS pokazateli_settings (
      id integer PRIMARY KEY CHECK (id = 1),
      bot_token_enc text,
      bot_username text,
      bot_first_name text,
      selected_chat_id text,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now()
    )`;
    await sql`CREATE TABLE IF NOT EXISTS pokazateli_chats (
      chat_id text PRIMARY KEY,
      title text NOT NULL,
      chat_type text NOT NULL,
      username text,
      is_active boolean NOT NULL DEFAULT true,
      bot_status text,
      added_at timestamptz NOT NULL DEFAULT now(),
      last_seen_at timestamptz NOT NULL DEFAULT now()
    )`;
    await sql`CREATE TABLE IF NOT EXISTS pokazateli_history (
      id bigserial PRIMARY KEY,
      kind text NOT NULL CHECK (kind IN ('report','schedule')),
      chat_id text NOT NULL,
      chat_title text NOT NULL,
      message text NOT NULL,
      telegram_message_id bigint,
      created_at timestamptz NOT NULL DEFAULT now()
    )`;
    await sql`CREATE INDEX IF NOT EXISTS pokazateli_history_created_idx ON pokazateli_history (created_at DESC)`;
  })().catch(error => { schemaPromise = null; throw error; });
  return schemaPromise;
}
function encryptionKey() { return Buffer.from(TOKEN_ENCRYPTION_KEY, 'hex'); }
function encryptToken(token) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(token, 'utf8'), cipher.final()]);
  return [iv.toString('hex'), cipher.getAuthTag().toString('hex'), encrypted.toString('hex')].join(':');
}
function decryptToken(value) {
  const [ivHex, tagHex, dataHex] = String(value || '').split(':');
  if (!ivHex || !tagHex || !dataHex) throw new Error('Stored bot token is invalid');
  const decipher = createDecipheriv('aes-256-gcm', encryptionKey(), Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]).toString('utf8');
}
function sign(value) { return createHmac('sha256', SESSION_SECRET).update(value).digest('base64url'); }
function createSession() {
  const payload = Buffer.from(JSON.stringify({ exp: Date.now() + 12 * 60 * 60 * 1000, v: 1 })).toString('base64url');
  return `${payload}.${sign(payload)}`;
}
function isValidSession(request) {
  const header = request.headers.get('authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const [payload, signature] = token.split('.');
  if (!payload || !signature) return false;
  const expected = sign(payload);
  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return false;
  try { return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')).exp > Date.now(); }
  catch { return false; }
}
function webhookSecret() {
  return createHmac('sha256', SESSION_SECRET).update('pokazateli-assistent:telegram-webhook:v1').digest('hex');
}
async function botApi(token, method, body = {}) {
  const response = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.ok) throw new Error(data.description || `Telegram API error (${response.status})`);
  return data.result;
}
async function currentSettings() {
  const rows = await sql`SELECT * FROM pokazateli_settings WHERE id = 1 LIMIT 1`;
  return rows[0] || null;
}
async function requireBot() {
  const settings = await currentSettings();
  if (!settings?.bot_token_enc) throw new Error('Сначала подключи Telegram-бота в разделе «Бот».');
  return { settings, token: decryptToken(settings.bot_token_enc) };
}
async function selectedChat(settings) {
  if (!settings?.selected_chat_id) throw new Error('Сначала выбери группу для отправки.');
  const rows = await sql`SELECT * FROM pokazateli_chats WHERE chat_id = ${settings.selected_chat_id} AND is_active = true LIMIT 1`;
  if (!rows[0]) throw new Error('Выбранная группа не найдена или бот был удалён из неё. Выбери другую группу.');
  return rows[0];
}
async function handleWebhook(request) {
  const supplied = request.headers.get('x-telegram-bot-api-secret-token') || '';
  const expected = webhookSecret();
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return new Response('Forbidden', { status: 403 });
  const update = await readJson(request);
  const memberUpdate = update.my_chat_member;
  const message = update.message || update.channel_post;
  const chat = memberUpdate?.chat || message?.chat;
  if (chat && (chat.type === 'group' || chat.type === 'supergroup')) {
    const status = memberUpdate?.new_chat_member?.status || null;
    const active = !status || ['member', 'administrator'].includes(status);
    const title = chat.title || chat.username || `Группа ${chat.id}`;
    await sql`INSERT INTO pokazateli_chats (chat_id, title, chat_type, username, is_active, bot_status, last_seen_at)
      VALUES (${String(chat.id)}, ${title}, ${chat.type}, ${chat.username || null}, ${active}, ${status}, now())
      ON CONFLICT (chat_id) DO UPDATE SET title = EXCLUDED.title, chat_type = EXCLUDED.chat_type,
        username = EXCLUDED.username, is_active = EXCLUDED.is_active,
        bot_status = COALESCE(EXCLUDED.bot_status, pokazateli_chats.bot_status), last_seen_at = now()`;
    if (!active) {
      await sql`UPDATE pokazateli_settings SET selected_chat_id = NULL, updated_at = now() WHERE id = 1 AND selected_chat_id = ${String(chat.id)}`;
    }
  }
  return new Response('ok', { status: 200 });
}
function formatDate(dateString) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateString || ''));
  if (!match) throw new Error('Укажи корректную дату.');
  return `${match[3]}.${match[2]}`;
}
function formatReport(body) {
  const date = formatDate(body.date);
  const type = String(body.type || '').trim().slice(0, 80);
  const description = String(body.description || '').trim().slice(0, 3500);
  if (!type || !description) throw new Error('Заполни вид тренировки и описание.');
  return [
    '🆕 ДОБАВЛЕН НОВЫЙ ОТЧЁТ О ТРЕНИРОВКЕ',
    '━━━━━━━━━━━━━━━━━━━━',
    `📅 Дата: ${date}`,
    `🏷️ Вид тренировки: ${type}`,
    '',
    '📝 Что делали:',
    description,
    '━━━━━━━━━━━━━━━━━━━━',
    '✅ Запись добавлена в журнал тренировок',
  ].join('\\n');
}
function formatSchedule(body) {
  const start = new Date(`${body.startDate}T12:00:00Z`);
  if (Number.isNaN(start.getTime())) throw new Error('Укажи дату начала недели.');
  if (start.getUTCDay() !== 1) throw new Error('Неделя должна начинаться с понедельника.');
  const days = Array.isArray(body.days) ? body.days : [];
  const rows = [];
  for (let i = 0; i < 7; i++) {
    const item = days[i] || {};
    const type = String(item.type || '').trim().slice(0, 80);
    const description = String(item.description || '').trim().slice(0, 500);
    if (!type && !description) continue;
    const day = new Date(start.getTime() + i * 86400000);
    const weekdays = ['Воскресенье','Понедельник','Вторник','Среда','Четверг','Пятница','Суббота'];
    const d = String(day.getUTCDate()).padStart(2, '0');
    const m = String(day.getUTCMonth() + 1).padStart(2, '0');
    rows.push([
      `📍 ${weekdays[day.getUTCDay()]} · ${d}.${m}`,
      `🏷️ ${type || 'Тренировка'}`,
      description ? `📝 ${description}` : '',
    ].filter(Boolean).join('\\n'));
  }
  if (!rows.length) throw new Error('Добавь хотя бы одну тренировку на неделю.');
  const last = new Date(start.getTime() + 6 * 86400000);
  const startLabel = `${String(start.getUTCDate()).padStart(2,'0')}.${String(start.getUTCMonth()+1).padStart(2,'0')}`;
  const endLabel = `${String(last.getUTCDate()).padStart(2,'0')}.${String(last.getUTCMonth()+1).padStart(2,'0')}`;
  return [
    '🗓️ НОВОЕ РАСПИСАНИЕ ТРЕНИРОВОК',
    '━━━━━━━━━━━━━━━━━━━━',
    `📅 Период: ${startLabel} – ${endLabel}`,
    '',
    rows.join('\\n\\n'),
    '━━━━━━━━━━━━━━━━━━━━',
    '✅ Расписание добавлено',
  ].join('\\n');
}
async function sendToChat(kind, message, origin) {
  if (message.length > 3900) throw new Error('Сообщение слишком длинное для Telegram. Сократи текст до 3900 символов.');
  const { settings, token } = await requireBot();
  const chat = await selectedChat(settings);
  const result = await botApi(token, 'sendMessage', { chat_id: chat.chat_id, text: message });
  const rows = await sql`INSERT INTO pokazateli_history (kind, chat_id, chat_title, message, telegram_message_id)
    VALUES (${kind}, ${chat.chat_id}, ${chat.title}, ${message}, ${String(result.message_id)}) RETURNING id, created_at`;
  return { ok: true, history: rows[0], chatTitle: chat.title };
}

async function handleApi(request, url, origin) {
  const path = url.pathname.replace(/\/+$/, '') || '/';
  if (path === '/health' && request.method === 'GET') return json({ ok: true, service: 'Pokazateli Assistent' }, 200, origin);
  // Public panel: no password or browser session required.
  await ensureSchema();

  if (path === '/api/settings' && request.method === 'GET') {
    const settings = await currentSettings();
    const chats = await sql`SELECT chat_id, title, chat_type, username, is_active, bot_status, added_at, last_seen_at
      FROM pokazateli_chats WHERE is_active = true ORDER BY title`;
    return json({ bot: settings?.bot_token_enc ? { connected: true, username: settings.bot_username, firstName: settings.bot_first_name } : { connected: false }, selectedChatId: settings?.selected_chat_id || null, chats }, 200, origin);
  }
  if (path === '/api/bot/connect' && request.method === 'POST') {
    const body = await readJson(request);
    const token = String(body.token || '').trim();
    if (!/^\d{5,}:[A-Za-z0-9_-]{20,}$/.test(token)) return json({ error: 'Похоже, токен Telegram введён неверно.' }, 400, origin);
    const me = await botApi(token, 'getMe');
    const urlBase = new URL(request.url).origin;
    await botApi(token, 'setWebhook', { url: `${urlBase}/telegram/webhook`, secret_token: webhookSecret(), allowed_updates: ['message','my_chat_member','channel_post'], drop_pending_updates: false });
    await sql`INSERT INTO pokazateli_settings (id, bot_token_enc, bot_username, bot_first_name, updated_at)
      VALUES (1, ${encryptToken(token)}, ${me.username || null}, ${me.first_name || null}, now())
      ON CONFLICT (id) DO UPDATE SET bot_token_enc = EXCLUDED.bot_token_enc, bot_username = EXCLUDED.bot_username,
        bot_first_name = EXCLUDED.bot_first_name, updated_at = now()`;
    return json({ ok: true, bot: { connected: true, username: me.username, firstName: me.first_name } }, 200, origin);
  }
  if (path === '/api/chats/refresh' && request.method === 'POST') {
    const { token } = await requireBot();
    await botApi(token, 'getWebhookInfo');
    const chats = await sql`SELECT chat_id, title, chat_type, username, is_active, bot_status, added_at, last_seen_at FROM pokazateli_chats WHERE is_active = true ORDER BY title`;
    return json({ ok: true, chats }, 200, origin);
  }
  if (path === '/api/chats/select' && request.method === 'POST') {
    const body = await readJson(request);
    const chatId = String(body.chatId || '');
    const rows = await sql`SELECT chat_id FROM pokazateli_chats WHERE chat_id = ${chatId} AND is_active = true LIMIT 1`;
    if (!rows[0]) return json({ error: 'Группа не найдена. Добавь бота в Telegram-группу и отправь там любое сообщение.' }, 404, origin);
    await sql`INSERT INTO pokazateli_settings (id, selected_chat_id, updated_at) VALUES (1, ${chatId}, now())
      ON CONFLICT (id) DO UPDATE SET selected_chat_id = EXCLUDED.selected_chat_id, updated_at = now()`;
    return json({ ok: true }, 200, origin);
  }
  if (path === '/api/reports/send' && request.method === 'POST') {
    const body = await readJson(request);
    const message = formatReport(body);
    const result = await sendToChat('report', message, origin);
    return json(result, 200, origin);
  }
  if (path === '/api/schedule/send' && request.method === 'POST') {
    const body = await readJson(request);
    const message = formatSchedule(body);
    const result = await sendToChat('schedule', message, origin);
    return json(result, 200, origin);
  }
  if (path === '/api/history' && request.method === 'GET') {
    const rows = await sql`SELECT id, kind, chat_id, chat_title, message, created_at FROM pokazateli_history ORDER BY created_at DESC LIMIT 100`;
    return json({ history: rows }, 200, origin);
  }
  return json({ error: 'Маршрут не найден.' }, 404, origin);
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const origin = request.headers.get('origin') || '';
    if (origin && !isAllowedOrigin(origin) && url.pathname !== '/telegram/webhook') return new Response('Origin not allowed', { status: 403 });
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin) });
    if (url.pathname === '/telegram/webhook' && request.method === 'POST') {
      try { await ensureSchema(); return await handleWebhook(request); }
      catch (error) { console.error('[pokazateli webhook]', error); return new Response('Webhook error', { status: 500 }); }
    }
    try { return await handleApi(request, url, origin); }
    catch (error) {
      console.error('[pokazateli api]', error);
      return json({ error: error?.message || 'Внутренняя ошибка сервера.' }, 400, origin);
    }
  },
};
