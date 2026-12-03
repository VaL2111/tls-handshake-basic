import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { createInterface } from 'node:readline';
import WebSocket from 'ws';
import { CryptoService } from '../crypto/crypto.service';
import {
  PROTOCOL_CONSTANTS,
  TlsEvent,
  type ApplicationMessage,
  type ReadyPayload,
  type SecureDataPayload,
  type ServerHelloPayload,
  type TlsErrorPayload,
  type WsEnvelope,
} from '../protocol/protocol.types';

const WS_URL = 'ws://localhost:3000';
const cryptoService = new CryptoService();
const ws = new WebSocket(WS_URL);
const rl = createInterface({ input: process.stdin, output: process.stdout });

let clientRandom = '';
let sessionKey: Buffer | undefined;

function send<T>(event: TlsEvent, data: T): void {
  const envelope: WsEnvelope<T> = { event, data };
  ws.send(JSON.stringify(envelope));
}

ws.on('open', () => {
  clientRandom = cryptoService.generateRandomBase64(
    PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH,
  );
  console.log(
    `[1] Надіслано CLIENT_HELLO (clientRandom: ${clientRandom.slice(0, 16)}...)`,
  );
  send(TlsEvent.CLIENT_HELLO, { clientRandom });
});

ws.on('message', (raw: WebSocket.RawData) => {
  const text = Buffer.isBuffer(raw)
    ? raw.toString('utf8')
    : Array.isArray(raw)
      ? Buffer.concat(raw).toString('utf8')
      : Buffer.from(raw).toString('utf8');

  const envelope = JSON.parse(text) as WsEnvelope;

  if (envelope.event === TlsEvent.SERVER_HELLO) {
    const { serverRandom, publicKeyPem } = envelope.data as ServerHelloPayload;
    console.log('[2] Отримано SERVER_HELLO (serverRandom + RSA publicKey)');

    const premaster = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.PREMASTER_BYTES_LENGTH,
    );
    const encryptedPremaster = cryptoService.encryptRsa(
      premaster,
      publicKeyPem,
    );
    console.log('[3] Надіслано зашифрований PREMASTER');
    send(TlsEvent.PREMASTER, { encryptedPremaster });

    sessionKey = cryptoService.deriveSessionKey(
      premaster,
      clientRandom,
      serverRandom,
    );
    console.log('[4] Згенеровано спільний ключ сеансу');

    const encryptedReady = cryptoService.encryptSymmetric(
      PROTOCOL_CONSTANTS.CLIENT_READY_MESSAGE,
      sessionKey,
    );
    console.log('[5] Надіслано зашифрований CLIENT_READY');
    send(TlsEvent.CLIENT_READY, { encryptedReady });
    return;
  }

  if (envelope.event === TlsEvent.SERVER_READY && sessionKey) {
    const { encryptedReady } = envelope.data as ReadyPayload;
    const readyText = cryptoService.decryptSymmetric(
      encryptedReady,
      sessionKey,
    );
    if (readyText !== PROTOCOL_CONSTANTS.SERVER_READY_MESSAGE) {
      ws.close(1008, 'Invalid SERVER_READY');
      return;
    }

    console.log('[6] SERVER_READY перевірено. Захищений канал відкрито.\n');
    console.log(
      'Для відправки повідомлення - введіть повідомлення\n' +
        'Для відправки файлу введіть "/file <шлях>"\n' +
        'Для виходу введіть "/exit"',
    );
    startPrompt();
    return;
  }

  if (envelope.event === TlsEvent.SECURE_DATA && sessionKey) {
    const { encryptedData } = envelope.data as SecureDataPayload;
    const json = cryptoService.decryptSymmetric(encryptedData, sessionKey);
    const message = JSON.parse(json) as ApplicationMessage;

    if (message.kind === 'chat') {
      console.log(`[Сервер]: ${message.text}`);
    } else if (message.kind === 'file_ack') {
      console.log(
        `[Сервер]: Файл "${message.filename}" (${message.savedBytes} байт) збережено`,
      );
    }
    return;
  }

  if (envelope.event === TlsEvent.ERROR) {
    const { message } = envelope.data as TlsErrorPayload;
    console.error(`[Помилка TLS]: ${message}`);
  }
});

ws.on('close', (code) => {
  console.log(`З'єднання закрито (код ${code})`);
  rl.close();
});

ws.on('error', (err) => {
  console.error(`Помилка підключення до ${WS_URL}: ${err.message}`);
  rl.close();
});

function startPrompt(): void {
  rl.on('line', (line) => {
    const input = line.trim();
    if (!input || !sessionKey) {
      return;
    }

    if (input === '/exit') {
      ws.close();
      return;
    }

    if (input.startsWith('/file ')) {
      const filePath = input.slice('/file '.length).trim();
      const key = sessionKey;
      void readFile(filePath, 'utf8')
        .then((content) => {
          const fileMsg: ApplicationMessage = {
            kind: 'file',
            filename: basename(filePath),
            content,
            timestamp: new Date().toISOString(),
          };
          const encryptedData = cryptoService.encryptSymmetric(
            JSON.stringify(fileMsg),
            key,
          );
          send(TlsEvent.SECURE_DATA, { encryptedData });
          console.log(`[Надіслано файл]: ${fileMsg.filename}`);
        })
        .catch((err: unknown) => {
          const msg = err instanceof Error ? err.message : String(err);
          console.error(`[Помилка читання файлу]: ${msg}`);
        });
      return;
    }

    const chatMsg: ApplicationMessage = {
      kind: 'chat',
      sender: 'client',
      text: input,
      timestamp: new Date().toISOString(),
    };
    const encryptedData = cryptoService.encryptSymmetric(
      JSON.stringify(chatMsg),
      sessionKey,
    );
    send(TlsEvent.SECURE_DATA, { encryptedData });
  });
}
