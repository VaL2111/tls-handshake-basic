# TLS/SSL Handshake Simulation (Basic Variant)

Імітація протоколу **TLS/SSL рукостискання** та захищеної передачі даних (повідомлення чату й текстові файли) на базі **TypeScript**, **NestJS** (WebSockets `ws`) та нативного криптографічного модуля **`node:crypto`**.

Проєкт реалізовано в межах розрахунково-графічної роботи (РГР / ЛР7) з дисципліни «Безпека програмного забезпечення».

---

## Схема протоколу рукостискання

```text
Клієнт                                                   Сервер (NestJS WS)
  |--- 1. CLIENT_HELLO (clientRandom) -------------------->|
  |<-- 2. SERVER_HELLO (serverRandom + RSA Public Key) ----|
  |--- 3. PREMASTER (RSA-OAEP(premasterSecret)) ---------->|
  |                                                        |
  |    [Локальна деривація sessionKey через HKDF-SHA256]   |
  |                                                        |
  |--- 4. CLIENT_READY (AES-256-GCM("READY")) ------------>|
  |<-- 5. SERVER_READY (AES-256-GCM("READY")) -------------|
  |                                                        |
  |<== 6. ЗАХИЩЕНИЙ КАНАЛ: Чат та Файли (AES-256-GCM) ====>|
```

### Використані криптографічні примітиви (`node:crypto`)

- **Генерація випадкових рядків (`clientRandom`, `serverRandom`, `premaster`):** `crypto.randomBytes` (CSPRNG).
- **Асиметричний обмін секретом:** `RSA-2048` зі схемою доповнення `RSA-OAEP` (`SHA-256`).
- **Деривація сеансового ключа:** `HKDF` (`SHA-256`) на основі `premasterSecret` та солі `clientRandom + serverRandom` (захист від Replay-атак).
- **Симетричний захищений канал:** автентифіковане шифрування `AES-256-GCM` (12-байтний `IV` + 16-байтний `authTag` для контролю цілісності кожного пакета).

---

## Вимоги до середовища

- **Node.js** `>= 22.12.0`
- **npm** `>= 10.0.0`

---

## Встановлення та запуск

```bash
# Встановлення залежностей
npm install

# Запуск NestJS WebSocket-сервера (порт 3000 за замовчуванням)
npm run start:dev

# Перевірка типів та лінтера
npm run lint
npm run build
```
