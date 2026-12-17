#include <M5Cardputer.h>
#include <WiFi.h>
#include <esp_wifi.h>

// Gedeelde buffer tussen Wi-Fi interrupt en main loop
portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;

struct SniffedPacket {
  bool ready = false;
  uint8_t srcMac[6];
  uint8_t dstMac[6];
  int8_t rssi;
  uint8_t channel;
  uint8_t payload[250];
  uint16_t payloadLen;
  uint32_t totalCount = 0;
};

SniffedPacket latestPkt;

int currentChannel = 1;
bool autoHop = true;
bool paused = false;
unsigned long lastHopMs = 0;
const unsigned long HOP_INTERVAL_MS = 350; // Snelle hop om RC-zenders te vangen

void IRAM_ATTR snifferCallback(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (paused || type != WIFI_PKT_MGMT) return;

  const wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  const uint8_t* frame = pkt->payload;
  int len = pkt->rx_ctrl.sig_len;

  // Controleer op Action Frame (0xD0) en Espressif OUI (18:FE:34) + ESP-NOW type (0x04)
  // Header: 24 bytes MAC + 15 bytes Vendor Specific Content = 39 bytes
  if (len >= 43 && frame[0] == 0xD0 &&
      frame[24] == 0x7F &&
      frame[25] == 0x18 && frame[26] == 0xFE && frame[27] == 0x34 &&
      frame[28] == 0x04) {

    // Trek 4 bytes 802.11 FCS (checksum) af van sig_len
    int dataLen = len - 39 - 4;
    if (dataLen < 0) dataLen = 0;
    if (dataLen > 250) dataLen = 250;

    portENTER_CRITICAL_ISR(&mux);
    memcpy(latestPkt.dstMac, &frame[4], 6);
    memcpy(latestPkt.srcMac, &frame[10], 6);
    latestPkt.rssi = pkt->rx_ctrl.rssi;
    latestPkt.channel = pkt->rx_ctrl.channel;
    latestPkt.payloadLen = dataLen;
    if (dataLen > 0) {
      memcpy(latestPkt.payload, &frame[39], dataLen);
    }
    latestPkt.totalCount++;
    latestPkt.ready = true;
    portEXIT_CRITICAL_ISR(&mux);
  }
}

void drawHeader() {
  M5Cardputer.Display.fillRect(0, 0, 240, 22, NAVY);
  M5Cardputer.Display.setTextColor(WHITE, NAVY);
  M5Cardputer.Display.setTextSize(1);
  M5Cardputer.Display.setCursor(4, 7);
  M5Cardputer.Display.printf("CH:%02d [%s] %s",
    currentChannel,
    autoHop ? "HOP" : "FIX",
    paused ? "PAUSE" : "LIVE");
}

void renderPacket(const SniffedPacket& p) {
  // Serial dump voor uitgebreide analyse op PC
  Serial.printf("\n[CH %02d | RSSI %d dBm | %u bytes] %02X:%02X:%02X:%02X:%02X:%02X -> %02X:%02X:%02X:%02X:%02X:%02X\nHEX: ",
    p.channel, p.rssi, p.payloadLen,
    p.srcMac[0], p.srcMac[1], p.srcMac[2], p.srcMac[3], p.srcMac[4], p.srcMac[5],
    p.dstMac[0], p.dstMac[1], p.dstMac[2], p.dstMac[3], p.dstMac[4], p.dstMac[5]);

  for (uint16_t i = 0; i < p.payloadLen; i++) {
    Serial.printf("%02X ", p.payload[i]);
  }
  Serial.print("\nTXT: ");
  for (uint16_t i = 0; i < p.payloadLen; i++) {
    char c = (p.payload[i] >= 32 && p.payload[i] <= 126) ? (char)p.payload[i] : '.';
    Serial.print(c);
  }
  Serial.println();

  // Schermweergave (240x135)
  M5Cardputer.Display.fillRect(0, 23, 240, 112, BLACK);
  M5Cardputer.Display.setTextSize(1);

  M5Cardputer.Display.setTextColor(GREEN, BLACK);
  M5Cardputer.Display.setCursor(4, 26);
  M5Cardputer.Display.printf("SRC: %02X:%02X:%02X:%02X:%02X:%02X  RSSI:%d",
    p.srcMac[0], p.srcMac[1], p.srcMac[2], p.srcMac[3], p.srcMac[4], p.srcMac[5], p.rssi);

  M5Cardputer.Display.setTextColor(CYAN, BLACK);
  M5Cardputer.Display.setCursor(4, 38);
  M5Cardputer.Display.printf("DST: %02X:%02X:%02X:%02X:%02X:%02X  LEN:%u (#%lu)",
    p.dstMac[0], p.dstMac[1], p.dstMac[2], p.dstMac[3], p.dstMac[4], p.dstMac[5],
    p.payloadLen, p.totalCount);

  // Toon eerste 24 bytes in HEX
  M5Cardputer.Display.setTextColor(YELLOW, BLACK);
  M5Cardputer.Display.setCursor(4, 54);
  int maxHex = min((int)p.payloadLen, 24);
  for (int i = 0; i < maxHex; i++) {
    M5Cardputer.Display.printf("%02X ", p.payload[i]);
    if ((i + 1) % 8 == 0) {
      M5Cardputer.Display.setCursor(4, M5Cardputer.Display.getCursorY() + 10);
    }
  }

  // Toon ASCII-weergave onderaan
  M5Cardputer.Display.setTextColor(WHITE, BLACK);
  M5Cardputer.Display.setCursor(4, 92);
  M5Cardputer.Display.print("TXT: ");
  int maxTxt = min((int)p.payloadLen, 32);
  for (int i = 0; i < maxTxt; i++) {
    char c = (p.payload[i] >= 32 && p.payload[i] <= 126) ? (char)p.payload[i] : '.';
    M5Cardputer.Display.print(c);
  }
}

void setChannel(int ch) {
  if (ch < 1) ch = 13;
  if (ch > 13) ch = 1;
  currentChannel = ch;
  esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
  drawHeader();
}

void setup() {
  auto cfg = M5.config();
  M5Cardputer.begin(cfg, true); // Init scherm + toetsenbord
  Serial.begin(115200);

  M5Cardputer.Display.setRotation(1);
  M5Cardputer.Display.fillScreen(BLACK);
  drawHeader();

  M5Cardputer.Display.setTextColor(LIGHTGREY, BLACK);
  M5Cardputer.Display.setCursor(4, 40);
  M5Cardputer.Display.println("Wachten op ESP-NOW...");
  M5Cardputer.Display.setCursor(4, 65);
  M5Cardputer.Display.println("[H] Auto-Hop  [,/.] Kanaal");
  M5Cardputer.Display.setCursor(4, 80);
  M5Cardputer.Display.println("[SPACE] Pauze  [C] Wis");

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_promiscuous_rx_cb(&snifferCallback);
}

void loop() {
  M5Cardputer.update();

  // Toetsenbordbediening
  if (M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) {
    auto status = M5Cardputer.Keyboard.keysState();
    for (auto c : status.word) {
      if (c == 'h' || c == 'H') {
        autoHop = !autoHop;
        drawHeader();
      } else if (c == ',' || c == ';') { // Links / vorig kanaal
        autoHop = false;
        setChannel(currentChannel - 1);
      } else if (c == '.' || c == '/') { // Rechts / volgend kanaal
        autoHop = false;
        setChannel(currentChannel + 1);
      } else if (c == ' ') {
        paused = !paused;
        drawHeader();
      } else if (c == 'c' || c == 'C') {
        M5Cardputer.Display.fillRect(0, 23, 240, 112, BLACK);
      }
    }
  }

  // Channel-hopping
  if (autoHop && !paused && (millis() - lastHopMs >= HOP_INTERVAL_MS)) {
    lastHopMs = millis();
    setChannel(currentChannel + 1);
  }

  // Nieuw pakket verwerken
  SniffedPacket copyPkt;
  bool hasNew = false;

  portENTER_CRITICAL(&mux);
  if (latestPkt.ready) {
    copyPkt = latestPkt;
    latestPkt.ready = false;
    hasNew = true;
  }
  portEXIT_CRITICAL(&mux);

  if (hasNew) {
    // Tip: zet autoHop automatisch uit zodra je een signaal vindt!
    if (autoHop) {
      autoHop = false;
      drawHeader();
    }
    renderPacket(copyPkt);
  }
}
