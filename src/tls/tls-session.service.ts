import { Injectable } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { CryptoService } from '../crypto/crypto.service';
import {
  HandshakeState,
  PROTOCOL_CONSTANTS,
  type ApplicationMessage,
  type ClientHelloPayload,
  type PremasterPayload,
  type ReadyPayload,
  type RsaKeyPair,
  type SecureDataPayload,
  type ServerHelloPayload,
} from '../protocol/protocol.types';

export interface TlsClientSession {
  readonly id: string;
  state: HandshakeState;
  clientRandom?: string;
  serverRandom?: string;
  rsaKeyPair?: RsaKeyPair;
  sessionKey?: Buffer;
}

@Injectable()
export class TlsSessionService {
  private readonly sessions = new Map<object, TlsClientSession>();

  constructor(private readonly cryptoService: CryptoService) {}

  createSession(clientRef: object): TlsClientSession {
    const session: TlsClientSession = {
      id: randomUUID().slice(0, 8),
      state: HandshakeState.WAIT_CLIENT_HELLO,
    };
    this.sessions.set(clientRef, session);
    return session;
  }

  removeSession(clientRef: object): string | undefined {
    const session = this.sessions.get(clientRef);
    this.sessions.delete(clientRef);
    return session?.id;
  }

  getSessionOrThrow(clientRef: object): TlsClientSession {
    const session = this.sessions.get(clientRef);
    if (!session) {
      throw new Error('TLS session does not exist for this connection');
    }
    return session;
  }

  // отримується рандом(привітання) від клієнта: перевіряється та запам'ятовується
  // сервер повертає рандом(привітання) та публічний ключ
  handleClientHello(
    clientRef: object,
    payload: ClientHelloPayload,
  ): ServerHelloPayload {
    const session = this.getSessionOrThrow(clientRef);
    this.assertState(session, HandshakeState.WAIT_CLIENT_HELLO);

    if (typeof payload?.clientRandom !== 'string') {
      throw new Error('Missing clientRandom in CLIENT_HELLO');
    }

    const clientRandomBytes = Buffer.from(payload.clientRandom, 'base64');
    if (clientRandomBytes.length !== PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH) {
      throw new Error('Invalid clientRandom byte length');
    }

    const serverRandom = this.cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH,
    );
    const rsaKeyPair = this.cryptoService.generateRsaKeyPair();

    session.clientRandom = payload.clientRandom;
    session.serverRandom = serverRandom;
    session.rsaKeyPair = rsaKeyPair;
    session.state = HandshakeState.WAIT_PREMASTER;

    return {
      serverRandom,
      publicKeyPem: rsaKeyPair.publicKeyPem,
    };
  }

  // отримується премастер від клієнта: перевіряється
  // створюється ключ сесії та видаляється rsa пара ключів
  handlePremaster(clientRef: object, payload: PremasterPayload): void {
    const session = this.getSessionOrThrow(clientRef);
    this.assertState(session, HandshakeState.WAIT_PREMASTER);

    if (typeof payload?.encryptedPremaster !== 'string') {
      throw new Error('Missing encryptedPremaster in PREMASTER');
    }
    if (!session.rsaKeyPair || !session.clientRandom || !session.serverRandom) {
      throw new Error('Incomplete handshake state before PREMASTER');
    }

    const premaster = this.cryptoService.decryptRsa(
      payload.encryptedPremaster,
      session.rsaKeyPair.privateKeyPem,
    );

    session.sessionKey = this.cryptoService.deriveSessionKey(
      premaster,
      session.clientRandom,
      session.serverRandom,
    );

    session.rsaKeyPair = undefined;
    session.state = HandshakeState.WAIT_CLIENT_READY;
  }

  // отримується payload від клієнта: iv, cipherText, authTag
  // дешифруємо cipherText за ключем сесії, встановлюємо з'єднання
  // і сервер повертає payload: iv, cipherText, authTag
  handleClientReady(clientRef: object, payload: ReadyPayload): ReadyPayload {
    const session = this.getSessionOrThrow(clientRef);
    this.assertState(session, HandshakeState.WAIT_CLIENT_READY);

    if (!session.sessionKey) {
      throw new Error('Session key is missing before CLIENT_READY');
    }
    if (!payload?.encryptedReady) {
      throw new Error('Missing encryptedReady payload');
    }

    const decryptedReady = this.cryptoService.decryptSymmetric(
      payload.encryptedReady,
      session.sessionKey,
    );

    if (decryptedReady !== PROTOCOL_CONSTANTS.CLIENT_READY_MESSAGE) {
      throw new Error('Invalid CLIENT_READY verification string');
    }

    session.state = HandshakeState.ESTABLISHED;

    const serverEncryptedReady = this.cryptoService.encryptSymmetric(
      PROTOCOL_CONSTANTS.SERVER_READY_MESSAGE,
      session.sessionKey,
    );

    return {
      encryptedReady: serverEncryptedReady,
    };
  }

  decryptApplicationMessage(
    clientRef: object,
    payload: SecureDataPayload,
  ): ApplicationMessage {
    const session = this.getSessionOrThrow(clientRef);
    this.assertState(session, HandshakeState.ESTABLISHED);

    if (!session.sessionKey) {
      throw new Error('Session key is missing in ESTABLISHED state');
    }
    if (!payload?.encryptedData) {
      throw new Error('Missing encryptedData payload');
    }

    const jsonPlaintext = this.cryptoService.decryptSymmetric(
      payload.encryptedData,
      session.sessionKey,
    );
    const parsed: unknown = JSON.parse(jsonPlaintext);

    if (!this.isValidApplicationMessage(parsed)) {
      throw new Error('Malformed decrypted application message structure');
    }

    return parsed;
  }

  encryptApplicationMessage(
    clientRef: object,
    message: ApplicationMessage,
  ): SecureDataPayload {
    const session = this.getSessionOrThrow(clientRef);
    this.assertState(session, HandshakeState.ESTABLISHED);

    if (!session.sessionKey) {
      throw new Error('Session key is missing in ESTABLISHED state');
    }

    const encryptedData = this.cryptoService.encryptSymmetric(
      JSON.stringify(message),
      session.sessionKey,
    );

    return { encryptedData };
  }

  private assertState(
    session: TlsClientSession,
    expected: HandshakeState,
  ): void {
    if (session.state !== expected) {
      throw new Error(
        `Unexpected handshake state: expected ${expected}, got ${session.state}`,
      );
    }
  }

  private isValidApplicationMessage(
    value: unknown,
  ): value is ApplicationMessage {
    if (typeof value !== 'object' || value === null || !('kind' in value)) {
      return false;
    }

    const candidate = value as Record<string, unknown>;
    if (candidate.kind === 'chat') {
      return (
        (candidate.sender === 'client' || candidate.sender === 'server') &&
        typeof candidate.text === 'string' &&
        typeof candidate.timestamp === 'string'
      );
    }
    if (candidate.kind === 'file') {
      return (
        typeof candidate.filename === 'string' &&
        typeof candidate.content === 'string' &&
        typeof candidate.timestamp === 'string'
      );
    }
    if (candidate.kind === 'file_ack') {
      return (
        typeof candidate.filename === 'string' &&
        typeof candidate.savedBytes === 'number' &&
        typeof candidate.timestamp === 'string'
      );
    }

    return false;
  }
}
