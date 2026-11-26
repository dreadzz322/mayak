// «Захват маяка» — прошивка СМОТРИТЕЛЯ (команда white).
//
// Раз в минуту освобождает маяк, используя протокол текущего раунда:
//   раунд 1: CAPTURE white <пароль>
//   раунд 2: CAPTURE white <hex(пароль XOR ключ)>
//   раунд 3: HELLO white -> NONCE white <n> -> CAPTURE white <HMAC>
//   раунд 4: молчит (маяк сам становится ничьим)
// Номер раунда смотритель узнаёт сам из http://192.168.4.1/state.
//
// Serial (115200): NOW — освободить маяк сейчас, PASS <пароль> — если судья
// сменил пароль на маяке, EVERY <сек> — период, HELP.

#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include "mbedtls/md.h"

// Должно совпадать с настройками маяка
static const char *AP_SSID = "MAYAK";
static const char *AP_PASS = "mayak2026";
static const char *BEACON = "http://192.168.4.1";
static String capturePass = "4821";
static const char XOR_KEY[] = "K7p!";
static const char *WHITE_KEY = "white-secret-90";

static const int PIN_LED = 2;            // встроенный светодиод devkit
static uint32_t periodMs = 60000;
static uint32_t lastRun = 0;
static bool firstRunDone = false;

static String toHex(const uint8_t *d, size_t n) {
  static const char *h = "0123456789abcdef";
  String s;
  for (size_t i = 0; i < n; i++) { s += h[d[i] >> 4]; s += h[d[i] & 15]; }
  return s;
}

static String xorHex(const String &p) {
  size_t kl = strlen(XOR_KEY);
  uint8_t b[64];
  size_t n = min((size_t)p.length(), sizeof(b));
  for (size_t i = 0; i < n; i++) b[i] = (uint8_t)p[i] ^ (uint8_t)XOR_KEY[i % kl];
  return toHex(b, n);
}

static String hmac4(const char *key, const String &text) {
  uint8_t out[32];
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                  (const uint8_t *)key, strlen(key),
                  (const uint8_t *)text.c_str(), text.length(), out);
  return toHex(out, 4);
}

static String post(const String &line) {
  HTTPClient http;
  http.begin(String(BEACON) + "/cmd");
  http.setTimeout(2000);
  http.addHeader("Content-Type", "text/plain");
  int code = http.POST(line);
  String r = code > 0 ? http.getString() : ("HTTP error " + String(code));
  http.end();
  r.trim();
  Serial.printf("  -> %s\n  <- %s\n", line.c_str(), r.c_str());
  return r;
}

// Возвращает номер раунда или 0, если игра не идёт
static int currentRound() {
  HTTPClient http;
  http.begin(String(BEACON) + "/state");
  http.setTimeout(2000);
  int code = http.GET();
  String s = code == 200 ? http.getString() : "";
  http.end();
  if (s.indexOf("\"active\":true") < 0) return 0;
  int p = s.indexOf("\"round\":");
  return p >= 0 ? s.substring(p + 8).toInt() : 0;
}

static void freeBeacon() {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("Нет связи с маяком, жду Wi-Fi...");
    return;
  }
  int r = currentRound();
  if (r == 0) {
    Serial.println("Игра не идёт — смотритель отдыхает");
    return;
  }
  if (r >= 4) {
    // В раунде 4 PIN смотрителю неизвестен: маяк освобождается сам
    Serial.printf("Раунд %d: смотритель молчит\n", r);
    return;
  }
  digitalWrite(PIN_LED, HIGH);
  Serial.printf("Смотритель, раунд %d:\n", r);
  if (r == 1) {
    post("CAPTURE white " + capturePass);
  } else if (r == 2) {
    post("CAPTURE white " + xorHex(capturePass));
  } else if (r == 3) {
    String n = post("HELLO white");
    if (n.startsWith("NONCE white ")) post("CAPTURE white " + hmac4(WHITE_KEY, n));
  }
  digitalWrite(PIN_LED, LOW);
}

static void serialCommand(String line) {
  line.trim();
  String up = line;
  up.toUpperCase();
  if (up == "NOW") {
    freeBeacon();
    lastRun = millis();
  } else if (up.startsWith("PASS ")) {
    capturePass = line.substring(5);
    capturePass.trim();
    Serial.printf("Пароль смотрителя: %s (XOR: %s)\n", capturePass.c_str(), xorHex(capturePass).c_str());
  } else if (up.startsWith("EVERY ")) {
    int s = up.substring(6).toInt();
    if (s >= 10) { periodMs = s * 1000UL; Serial.printf("Период: %d с\n", s); }
    else Serial.println("Минимум 10 секунд");
  } else if (line.length()) {
    Serial.println("Команды: NOW | PASS <пароль> | EVERY <секунды> | HELP");
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(PIN_LED, OUTPUT);
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.begin(AP_SSID, AP_PASS);
  Serial.println();
  Serial.println("СМОТРИТЕЛЬ: подключаюсь к MAYAK...");
  Serial.println("Команды: NOW | PASS <пароль> | EVERY <секунды> | HELP");
  lastRun = millis();
}

void loop() {
  static bool wasConnected = false;
  bool c = WiFi.status() == WL_CONNECTED;
  if (c != wasConnected) {
    Serial.println(c ? "Подключён к маяку" : "Связь с маяком потеряна");
    wasConnected = c;
  }
  if (!c) {   // мигаем, пока нет связи
    digitalWrite(PIN_LED, (millis() / 250) % 2);
  } else {
    digitalWrite(PIN_LED, LOW);   // во время обхода freeBeacon() зажигает его сам
  }

  // Первый обход через 15 с после старта, дальше — по периоду
  uint32_t wait = firstRunDone ? periodMs : 15000;
  if (millis() - lastRun >= wait) {
    lastRun = millis();
    firstRunDone = true;
    freeBeacon();
  }

  static String buf;
  while (Serial.available()) {
    char ch = Serial.read();
    if (ch == '\n' || ch == '\r') { serialCommand(buf); buf = ""; }
    else if (buf.length() < 64) buf += ch;
  }
  delay(10);
}
