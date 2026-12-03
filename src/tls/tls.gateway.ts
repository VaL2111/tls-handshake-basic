import { Logger } from '@nestjs/common';
import {
  ConnectedSocket,
  MessageBody,
  SubscribeMessage,
  WebSocketGateway,
  type OnGatewayConnection,
  type OnGatewayDisconnect,
  type WsResponse,
} from '@nestjs/websockets';
import { mkdir, writeFile } from 'node:fs/promises';
import { basename, join } from 'node:path';
import WebSocket from 'ws';
import {
  TlsEvent,
  type ClientHelloPayload,
  type PremasterPayload,
  type ReadyPayload,
  type SecureDataPayload,
  type ServerHelloPayload,
  type TlsErrorPayload,
} from '../protocol/protocol.types';
import { TlsSessionService } from './tls-session.service';

const RECEIVED_FILES_DIR = join(process.cwd(), 'received-files');

@WebSocketGateway()
export class TlsGateway implements OnGatewayConnection, OnGatewayDisconnect {
  private readonly logger = new Logger(TlsGateway.name);

  constructor(private readonly tlsSessionService: TlsSessionService) {}

  handleConnection(client: WebSocket): void {
    const session = this.tlsSessionService.createSession(client);
    this.logger.log(
      `[${session.id}] Клієнт підключився. Стан: ${session.state}`,
    );
  }

  handleDisconnect(client: WebSocket): void {
    const sessionId = this.tlsSessionService.removeSession(client);
    if (sessionId) {
      this.logger.log(`[${sessionId}] З'єднання закрито, сесію видалено`);
    }
  }

  @SubscribeMessage(TlsEvent.CLIENT_HELLO)
  onClientHello(
    @ConnectedSocket() client: WebSocket,
    @MessageBody() payload: ClientHelloPayload,
  ): WsResponse<ServerHelloPayload | TlsErrorPayload> {
    try {
      const session = this.tlsSessionService.getSessionOrThrow(client);
      this.logger.log(
        `[${session.id}] 1. Отримано CLIENT_HELLO (clientRandom: ${payload.clientRandom?.slice(0, 16)}...)`,
      );

      const serverHello = this.tlsSessionService.handleClientHello(
        client,
        payload,
      );

      this.logger.log(
        `[${session.id}] 2. Відправлено SERVER_HELLO (serverRandom + publicKey)`,
      );

      return {
        event: TlsEvent.SERVER_HELLO,
        data: serverHello,
      };
    } catch (error) {
      return this.terminateWithProtocolError(client, error);
    }
  }

  @SubscribeMessage(TlsEvent.PREMASTER)
  onPremaster(
    @ConnectedSocket() client: WebSocket,
    @MessageBody() payload: PremasterPayload,
  ): WsResponse<TlsErrorPayload> | undefined {
    try {
      const session = this.tlsSessionService.getSessionOrThrow(client);
      this.logger.log(
        `[${session.id}] 4. Отримано зашифрований PREMASTER (${payload.encryptedPremaster?.slice(0, 20)}...)`,
      );

      this.tlsSessionService.handlePremaster(client, payload);

      this.logger.log(
        `[${session.id}] 5. PREMASTER розшифровано приватним ключем RSA. Згенеровано sessionKey`,
      );
      return undefined;
    } catch (error) {
      return this.terminateWithProtocolError(client, error);
    }
  }

  @SubscribeMessage(TlsEvent.CLIENT_READY)
  onClientReady(
    @ConnectedSocket() client: WebSocket,
    @MessageBody() payload: ReadyPayload,
  ): WsResponse<ReadyPayload | TlsErrorPayload> {
    try {
      const session = this.tlsSessionService.getSessionOrThrow(client);
      const serverReady = this.tlsSessionService.handleClientReady(
        client,
        payload,
      );

      this.logger.log(
        `[${session.id}] 6-7. CLIENT_READY перевірено. Відправлено SERVER_READY. Канал захищено (ESTABLISHED)`,
      );

      return {
        event: TlsEvent.SERVER_READY,
        data: serverReady,
      };
    } catch (error) {
      return this.terminateWithProtocolError(client, error);
    }
  }

  @SubscribeMessage(TlsEvent.SECURE_DATA)
  async onSecureData(
    @ConnectedSocket() client: WebSocket,
    @MessageBody() payload: SecureDataPayload,
  ): Promise<WsResponse<SecureDataPayload | TlsErrorPayload>> {
    try {
      const session = this.tlsSessionService.getSessionOrThrow(client);
      this.logger.log(
        `[${session.id}] Зашифрований пакет у мережі (ciphertext: ${payload.encryptedData?.ciphertext?.slice(0, 24)}...)`,
      );

      const message = this.tlsSessionService.decryptApplicationMessage(
        client,
        payload,
      );

      if (message.kind === 'chat') {
        this.logger.log(
          `[${session.id}] Розшифровано повідомлення чату: "${message.text}"`,
        );

        const reply = this.tlsSessionService.encryptApplicationMessage(client, {
          kind: 'chat',
          sender: 'server',
          text: `Сервер отримав повідомлення (${message.text.length} симв.): "${message.text}"`,
          timestamp: new Date().toISOString(),
        });

        return {
          event: TlsEvent.SECURE_DATA,
          data: reply,
        };
      }

      if (message.kind === 'file') {
        const safeFilename = basename(message.filename) || 'uploaded.txt';
        await mkdir(RECEIVED_FILES_DIR, { recursive: true });
        const targetPath = join(RECEIVED_FILES_DIR, safeFilename);
        await writeFile(targetPath, message.content, 'utf8');

        const savedBytes = Buffer.byteLength(message.content, 'utf8');
        this.logger.log(
          `[${session.id}] Розшифровано та збережено файл "${safeFilename}" (${savedBytes} байт) -> received-files/${safeFilename}`,
        );

        const ack = this.tlsSessionService.encryptApplicationMessage(client, {
          kind: 'file_ack',
          filename: safeFilename,
          savedBytes,
          timestamp: new Date().toISOString(),
        });

        return {
          event: TlsEvent.SECURE_DATA,
          data: ack,
        };
      }

      return this.terminateWithProtocolError(
        client,
        new Error(`Unsupported message kind: ${message.kind}`),
      );
    } catch (error) {
      return this.terminateWithProtocolError(client, error);
    }
  }

  private terminateWithProtocolError(
    client: WebSocket,
    error: unknown,
  ): WsResponse<TlsErrorPayload> {
    const reason =
      error instanceof Error ? error.message : 'Unknown TLS protocol error';
    const sessionId = this.tlsSessionService.removeSession(client) ?? 'unknown';

    this.logger.warn(
      `[${sessionId}] Фатальна помилка TLS-протоколу: ${reason}. Сесію примусово розірвано.`,
    );

    setImmediate(() => {
      if (client.readyState === WebSocket.OPEN) {
        client.close(1008, 'TLS Fatal Alert');
      }
    });

    return {
      event: TlsEvent.ERROR,
      data: { message: reason },
    };
  }
}
