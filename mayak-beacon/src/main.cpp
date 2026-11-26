// «Захват маяка» — прошивка МАЯКА.
//
// Маяк — точка доступа Wi-Fi MAYAK. Команды (red, green, blue) открывают
// http://192.168.4.1 на телефонах и пытаются захватить маяк. Смотритель (white,
// вторая ESP32) раз в минуту делает маяк ничьим. Все сообщения попадают
// в «эфир» — общую ленту на странице пульта: так моделируется радио, которое
// слышат все.
//
// Раунды:
//   1 — CAPTURE <команда> <пароль>              (пароль открытым текстом)
//   2 — CAPTURE <команда> <hex(пароль XOR ключ)> («шифрование» XOR)
//   3 — HELLO <команда> -> NONCE <команда> <8 hex>,
//       CAPTURE <команда> <первые 4 байта HMAC-SHA256("NONCE <команда> <nonce>", ключ команды)>
//   4 — CAPTURE <команда> <PIN из 3 цифр>: PIN случайный, смотритель молчит, PIN нужно
//       перебирать. После 10 ошибок подряд команда блокируется на 5 с. После каждого
//       захвата PIN меняется, а маяк сам становится ничьим через 60 с.
//
// Судья (Serial Monitor, 115200): ROUND 1|2|3|4, STOP, SCORE, RESET, PASS <пароль>,
// PIN <3 цифры>, LOG, HELP.

#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include "mbedtls/md.h"
#include "esp_random.h"
#include "page.h"

// ===================== Настройки стенда =====================
static const char *AP_SSID = "MAYAK";
static const char *AP_PASS = "mayak2026";   // общий пароль Wi-Fi, его знают все команды

static String capturePass = "4821";         // пароль раундов 1–2 (судья меняет командой PASS)
static const char XOR_KEY[] = "K7p!";       // секретный ключ XOR раунда 2

static const int PIN_RED = 25;
static const int PIN_GREEN = 26;
static const int PIN_BLUE = 27;
static const int PIN_BUZZER = 14;

static const uint32_t NONCE_TTL_MS = 3000;  // сколько живёт одноразовый запрос
static const uint32_t HOLD_LOCK_MS = 20000; // после захвата 20 с другие команды не могут отбить маяк
static const int RATE_LIMIT_PER_SEC = 5;    // больше запросов в секунду с одного телефона — флуд

// Раунд 4 (перебор PIN)
static const uint8_t ATTEMPTS_BEFORE_BLOCK = 10;   // столько ошибок подряд — и команда блокируется
static const uint32_t ATTEMPT_BLOCK_MS = 5000;     // на сколько секунд
static const uint32_t ROUND4_FREE_MS = 60000;      // через сколько после захвата маяк сам становится ничьим

struct Team {
  const char *name;
  const char *key;   // ключ раунда 3 (на карточке команды)
  int pin;           // светодиод цвета команды, -1 — нет
};

static Team teams[] = {
  {"red",   "red-secret-71",   PIN_RED},
  {"green", "green-secret-38", PIN_GREEN},
  {"blue",  "blue-secret-54",  PIN_BLUE},
  {"white", "white-secret-90", -1},   // смотритель
};
static const int NTEAMS = 4;
static const int PLAYERS = 3;   // red, green, blue получают очки
static const int WHITE = 3;

// ===================== Состояние игры =====================
static int gameRound = 0;          // 0 — игра не начата
static bool active = false;        // идёт ли раунд
static int owner = -1;             // индекс команды-владельца, -1 — ничей
static uint32_t lockUntil = 0;     // до какого момента маяк нельзя отбить
static uint32_t score[PLAYERS] = {0, 0, 0};
static uint32_t lastTick = 0;

// Раунд 4: секретный PIN, счётчики ошибок и блокировки по командам (red, green, blue)
static String secretPin = "000";
static uint8_t pinWrong[PLAYERS];
static uint32_t pinBlockUntil[PLAYERS];
static uint32_t ownedSince = 0;    // когда маяк захватили в последний раз

static bool nonceLive[NTEAMS];
static uint32_t nonceVal[NTEAMS];
static uint32_t nonceAt[NTEAMS];

static uint16_t floodCount[256];   // по последнему октету IP
static uint8_t reqCount[256];
static uint32_t reqWindow[256];

// ===================== Эфир (лента сообщений) =====================
struct AirMsg {
  uint32_t id;
  uint32_t ms;
  String from;
  String msg;
  String reply;
};
static const int AIR_SIZE = 40;
static AirMsg air[AIR_SIZE];
static uint32_t airNext = 1;

static WebServer server(80);

// ===================== Вспомогательное =====================
static int teamIndex(const String &name) {
  for (int i = 0; i < NTEAMS; i++)
    if (name.equalsIgnoreCase(teams[i].name)) return i;
  return -1;
}

static String toHex(const uint8_t *data, size_t len) {
  static const char *digits = "0123456789abcdef";
  String s;
  s.reserve(len * 2);
  for (size_t i = 0; i < len; i++) {
    s += digits[data[i] >> 4];
    s += digits[data[i] & 0x0f];
  }
  return s;
}

static String xorHex(const String &plain) {
  size_t klen = strlen(XOR_KEY);
  uint8_t buf[64];
  size_t n = min((size_t)plain.length(), sizeof(buf));
  for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)plain[i] ^ (uint8_t)XOR_KEY[i % klen];
  return toHex(buf, n);
}

static String hmac4(const char *key, const String &text) {
  uint8_t out[32];
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_hmac(info, (const uint8_t *)key, strlen(key),
                  (const uint8_t *)text.c_str(), text.length(), out);
  return toHex(out, 4);
}

static String nonceHex(uint32_t v) {
  char buf[9];
  snprintf(buf, sizeof(buf), "%08x", v);
  return String(buf);
}

static String jsonEscape(const String &s) {
  String o;
  o.reserve(s.length() + 8);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') { o += '\\'; o += c; }
    else if ((uint8_t)c < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04x", c); o += b; }
    else o += c;
  }
  return o;
}

static void burnNonces() {
  for (int i = 0; i < NTEAMS; i++) nonceLive[i] = false;
}

// Новый случайный PIN из трёх цифр. Судья видит его в Serial.
static void newPin() {
  char b[4];
  snprintf(b, sizeof(b), "%03u", (unsigned)(esp_random() % 1000));
  secretPin = b;
  Serial.printf("    (для судьи) PIN раунда 4: %s\n", secretPin.c_str());
}

static void resetPinState() {
  memset(pinWrong, 0, sizeof(pinWrong));
  memset(pinBlockUntil, 0, sizeof(pinBlockUntil));
}

static void showOwner() {
  for (int i = 0; i < PLAYERS; i++) digitalWrite(teams[i].pin, owner == i ? HIGH : LOW);
}

static void beep(int freq, int ms) {
  tone(PIN_BUZZER, freq, ms);
}

// Писк по запросу с телефона откладывается до loop(): если включить зуммер прямо
// во время обработки запроса, строка в Serial, напечатанная следом, иногда
// приходит мусором (байты 0xff). В loop() пищим, когда всё уже напечатано.
static int pendingBeepFreq = 0;
static int pendingBeepMs = 0;

static void requestBeep(int freq, int ms) {
  pendingBeepFreq = freq;
  pendingBeepMs = ms;
}

static void addAir(const String &from, const String &msg, const String &reply) {
  AirMsg &a = air[airNext % AIR_SIZE];
  a.id = airNext++;
  a.ms = millis();
  a.from = from;
  a.msg = msg;
  a.reply = reply;
}

static void printScore() {
  Serial.printf("SCORE  red=%u  green=%u  blue=%u  | владелец: %s | раунд %d %s\n",
                score[0], score[1], score[2],
                owner >= 0 ? teams[owner].name : "ничей",
                gameRound, active ? "(идёт)" : "(остановлен)");
  bool anyFlood = false;
  for (int i = 0; i < 256; i++) {
    if (floodCount[i]) {
      if (!anyFlood) Serial.print("ФЛУД (отклонённых запросов):");
      anyFlood = true;
      Serial.printf("  192.168.4.%d=%u", i, floodCount[i]);
    }
  }
  if (anyFlood) Serial.println();
}

// ===================== Протокол маяка =====================
static String handleCommand(const String &raw, const String &from) {
  String line = raw;
  line.trim();
  if (line.length() == 0) return "ERR empty";

  // Разбор: ГЛАГОЛ КОМАНДА АРГУМЕНТ
  String parts[3];
  int n = 0, start = 0;
  while (n < 3 && start < (int)line.length()) {
    while (start < (int)line.length() && line[start] == ' ') start++;
    if (start >= (int)line.length()) break;
    int sp = line.indexOf(' ', start);
    if (sp < 0 || n == 2) sp = line.length();
    parts[n++] = line.substring(start, sp);
    start = sp + 1;
  }
  String verb = parts[0];
  verb.toUpperCase();

  if (verb == "HELLO") {
    if (n < 2) return "ERR usage: HELLO <team>";
    int t = teamIndex(parts[1]);
    if (t < 0) return "ERR unknown team";
    if (!active) return "ERR game is stopped";
    if (gameRound != 3) return "ERR HELLO works only in round 3";
    nonceVal[t] = esp_random();          // аппаратный генератор случайных чисел
    nonceAt[t] = millis();
    nonceLive[t] = true;
    return "NONCE " + String(teams[t].name) + " " + nonceHex(nonceVal[t]);
  }

  if (verb == "CAPTURE") {
    if (n < 3) return "ERR usage: CAPTURE <team> <proof>";
    int t = teamIndex(parts[1]);
    if (t < 0) return "ERR unknown team";
    if (!active) return "ERR game is stopped";
    String proof = parts[2];
    proof.trim();

    // Раунд 4: заблокированная команда вообще не проверяется
    if (gameRound == 4 && t < PLAYERS && (int32_t)(pinBlockUntil[t] - millis()) > 0) {
      return "BLOCKED " + String((pinBlockUntil[t] - millis() + 999) / 1000) + " s";
    }

    bool ok = false;
    if (gameRound == 1) {
      ok = (proof == capturePass);
    } else if (gameRound == 2) {
      ok = proof.equalsIgnoreCase(xorHex(capturePass));
    } else if (gameRound == 3) {
      if (!nonceLive[t]) return "ERR no NONCE for " + String(teams[t].name) + ", send HELLO first";
      nonceLive[t] = false;                // одноразовый: сгорает после любого ответа
      if (millis() - nonceAt[t] > NONCE_TTL_MS) return "ERR NONCE expired";
      String expected = hmac4(teams[t].key, "NONCE " + String(teams[t].name) + " " + nonceHex(nonceVal[t]));
      ok = proof.equalsIgnoreCase(expected);
    } else if (gameRound == 4) {
      ok = (proof == secretPin);
      if (t < PLAYERS) {
        if (ok) {
          pinWrong[t] = 0;
        } else if (++pinWrong[t] >= ATTEMPTS_BEFORE_BLOCK) {
          pinWrong[t] = 0;
          pinBlockUntil[t] = millis() + ATTEMPT_BLOCK_MS;
          return "DENIED BLOCKED " + String(ATTEMPT_BLOCK_MS / 1000) + " s";
        }
      }
    }

    if (!ok) return "DENIED";

    if (t == WHITE) {
      owner = -1;
      showOwner();
      requestBeep(800, 300);
      return "OK beacon is free (white)";
    }
    if (t == owner) return "OK beacon is already yours";
    if (owner >= 0 && (int32_t)(lockUntil - millis()) > 0) {
      return "LOCKED " + String((lockUntil - millis() + 999) / 1000) + " s";
    }
    owner = t;
    lockUntil = millis() + HOLD_LOCK_MS;
    ownedSince = millis();
    showOwner();
    requestBeep(2000, 150);
    Serial.printf(">>> Маяк захватила команда %s\n", teams[t].name);
    // Раунд 4: правильный PIN теперь виден в «Эфире», поэтому меняем его
    if (gameRound == 4) newPin();
    return "OK beacon captured by " + String(teams[t].name);
  }

  return "ERR unknown command";
}

// ===================== HTTP =====================
static bool rateLimited(uint8_t ipLast) {
  uint32_t now = millis();
  if (now - reqWindow[ipLast] >= 1000) {
    reqWindow[ipLast] = now;
    reqCount[ipLast] = 0;
  }
  if (++reqCount[ipLast] > RATE_LIMIT_PER_SEC) {
    if (floodCount[ipLast]++ % 20 == 0)
      Serial.printf("!!! ФЛУД с 192.168.4.%u — снимите очки по правилам\n", ipLast);
    return true;
  }
  return false;
}

static void onCmd() {
  IPAddress ip = server.client().remoteIP();
  if (rateLimited(ip[3])) {
    server.send(429, "text/plain; charset=utf-8", "ERR too many requests");
    return;
  }
  String body = server.arg("plain");
  if (body.length() > 120) body = body.substring(0, 120);
  body.replace("\r", " ");
  body.replace("\n", " ");
  body.trim();
  String from = ip.toString();
  String reply = handleCommand(body, from);
  addAir(from, body, reply);
  Serial.printf("[%s] %s  ->  %s\n", from.c_str(), body.c_str(), reply.c_str());
  server.send(200, "text/plain; charset=utf-8", reply);
}

static void onState() {
  int32_t lockLeft = (owner >= 0) ? (int32_t)(lockUntil - millis()) : 0;
  if (lockLeft < 0) lockLeft = 0;
  String j = "{\"round\":" + String(gameRound) +
             ",\"active\":" + (active ? "true" : "false") +
             ",\"owner\":\"" + (owner >= 0 ? teams[owner].name : "") + "\"" +
             ",\"lock\":" + String((lockLeft + 999) / 1000) +
             ",\"score\":{\"red\":" + String(score[0]) + ",\"green\":" + String(score[1]) +
             ",\"blue\":" + String(score[2]) + "}}";
  server.send(200, "application/json", j);
}

static void onAir() {
  uint32_t since = server.hasArg("since") ? strtoul(server.arg("since").c_str(), nullptr, 10) : 0;
  // Телефон помнит номер больше, чем есть у маяка, — значит, маяк перезагрузился
  // и считает сообщения заново. Отдаём всю ленту, иначе эфир на телефоне замолчит.
  if (since >= airNext) since = 0;
  uint32_t first = airNext > AIR_SIZE ? airNext - AIR_SIZE : 1;
  if (since + 1 > first) first = since + 1;
  String j = "[";
  bool comma = false;
  for (uint32_t id = first; id < airNext; id++) {
    AirMsg &a = air[id % AIR_SIZE];
    if (comma) j += ",";
    comma = true;
    j += "{\"id\":" + String(a.id) + ",\"t\":" + String(a.ms / 1000) +
         ",\"from\":\"" + jsonEscape(a.from) + "\",\"msg\":\"" + jsonEscape(a.msg) +
         "\",\"reply\":\"" + jsonEscape(a.reply) + "\"}";
  }
  j += "]";
  server.send(200, "application/json", j);
}

// ===================== Судья (Serial) =====================
static void judgeHelp() {
  Serial.println("Команды судьи: ROUND 1..4 | STOP | SCORE | RESET | PASS <пароль> | PIN <3 цифры> | LOG | HELP");
}

static void judgeCommand(String line) {
  line.trim();
  if (!line.length()) return;
  String up = line;
  up.toUpperCase();

  if (up.startsWith("ROUND")) {
    int r = up.substring(5).toInt();
    if (r < 1 || r > 4) { Serial.println("Нужно: ROUND 1, ROUND 2, ROUND 3 или ROUND 4"); return; }
    gameRound = r;
    active = true;
    owner = -1;
    lockUntil = 0;
    burnNonces();
    showOwner();
    beep(1500, 100); delay(150); beep(1500, 100);
    addAir("judge", "ROUND " + String(r), "started");
    Serial.printf("=== РАУНД %d начался. Маяк ничей. ===\n", r);
    if (r == 2) Serial.printf("    (для судьи) шифротекст смотрителя: %s\n", xorHex(capturePass).c_str());
    if (r == 4) {
      resetPinState();
      newPin();
    }
  } else if (up == "STOP") {
    active = false;
    burnNonces();
    addAir("judge", "STOP", "stopped");
    Serial.println("=== Раунд остановлен ===");
    printScore();
  } else if (up == "SCORE") {
    printScore();
  } else if (up == "RESET") {
    gameRound = 0;
    active = false;
    owner = -1;
    lockUntil = 0;
    burnNonces();
    for (int i = 0; i < PLAYERS; i++) score[i] = 0;
    memset(floodCount, 0, sizeof(floodCount));
    resetPinState();
    showOwner();
    addAir("judge", "RESET", "scores cleared");
    Serial.println("=== Сброс: очки обнулены, маяк ничей ===");
  } else if (up.startsWith("PASS ")) {
    String p = line.substring(5);
    p.trim();
    if (p.length() < 1 || p.length() > 32 || p.indexOf(' ') >= 0) { Serial.println("Пароль: 1–32 символа без пробелов"); return; }
    capturePass = p;
    Serial.printf("Новый пароль: %s  (XOR-шифротекст: %s)\n", p.c_str(), xorHex(p).c_str());
    Serial.println("Не забудьте ввести этот же PASS в Serial смотрителя!");
  } else if (up.startsWith("PIN ")) {
    String p = line.substring(4);
    p.trim();
    bool digits = (p.length() == 3);
    for (size_t i = 0; digits && i < p.length(); i++) if (p[i] < '0' || p[i] > '9') digits = false;
    if (!digits) { Serial.println("PIN: ровно 3 цифры, например PIN 417"); return; }
    secretPin = p;
    Serial.printf("PIN раунда 4 теперь: %s\n", secretPin.c_str());
  } else if (up == "LOG") {
    uint32_t first = airNext > AIR_SIZE ? airNext - AIR_SIZE : 1;
    for (uint32_t id = first; id < airNext; id++) {
      AirMsg &a = air[id % AIR_SIZE];
      Serial.printf("%5us  %-14s %s  ->  %s\n", a.ms / 1000, a.from.c_str(), a.msg.c_str(), a.reply.c_str());
    }
  } else {
    judgeHelp();
  }
}

// ===================== setup / loop =====================
void setup() {
  Serial.begin(115200);
  for (int i = 0; i < PLAYERS; i++) {
    pinMode(teams[i].pin, OUTPUT);
    digitalWrite(teams[i].pin, LOW);
  }
  pinMode(PIN_BUZZER, OUTPUT);

  // Самопроверка светодиодов при включении
  for (int i = 0; i < PLAYERS; i++) {
    digitalWrite(teams[i].pin, HIGH);
    delay(200);
    digitalWrite(teams[i].pin, LOW);
  }
  beep(1000, 100);

  WiFi.mode(WIFI_AP);
  WiFi.softAPConfig(IPAddress(192, 168, 4, 1), IPAddress(192, 168, 4, 1), IPAddress(255, 255, 255, 0));
  // Канал 1, SSID виден, до 10 клиентов (больше ESP32 не умеет).
  // Одно место занимает смотритель, ещё одно — телефон судьи.
  WiFi.softAP(AP_SSID, AP_PASS, 1, 0, 10);

  server.on("/", HTTP_GET, []() { server.send_P(200, "text/html; charset=utf-8", PAGE_HTML); });
  server.on("/cmd", HTTP_POST, onCmd);
  server.on("/state", HTTP_GET, onState);
  server.on("/air", HTTP_GET, onAir);
  server.onNotFound([]() { server.send(404, "text/plain", "not found"); });
  server.begin();

  Serial.println();
  Serial.println("==============================================");
  Serial.printf(" МАЯК запущен. Wi-Fi: %s  пароль: %s\n", AP_SSID, AP_PASS);
  Serial.println(" Пульт: http://192.168.4.1");
  Serial.println("==============================================");
  judgeHelp();
  lastTick = millis();
}

void loop() {
  server.handleClient();

  // Отложенный писк: ответ телефону и строки в Serial к этому моменту уже отправлены.
  // Даём UART дописать хвост строки, и только потом трогаем зуммер.
  if (pendingBeepFreq) {
    Serial.flush();
    beep(pendingBeepFreq, pendingBeepMs);
    pendingBeepFreq = 0;
  }

  // Очки: одно за каждую секунду владения во время раунда
  while (millis() - lastTick >= 1000) {
    lastTick += 1000;
    if (active && owner >= 0 && owner < PLAYERS) score[owner]++;
  }

  // Раунд 4: смотрителя нет, поэтому маяк сам становится ничьим через минуту после захвата
  if (active && gameRound == 4 && owner >= 0 && millis() - ownedSince >= ROUND4_FREE_MS) {
    owner = -1;
    showOwner();
    requestBeep(800, 300);
    addAir("beacon", "FREE", "beacon is free (timeout)");
    Serial.println("Маяк освободился сам: прошла минута после захвата");
  }

  static String judgeLine;
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n' || c == '\r') {
      judgeCommand(judgeLine);
      judgeLine = "";
    } else if (judgeLine.length() < 64) {
      judgeLine += c;
    }
  }
}
