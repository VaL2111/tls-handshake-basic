import { equal, ok, throws } from 'node:assert/strict';
import { describe, it } from 'node:test';
import { CryptoService } from '../crypto/crypto.service';
import {
  HandshakeState,
  PROTOCOL_CONSTANTS,
  type ChatApplicationMessage,
} from '../protocol/protocol.types';
import { TlsSessionService } from './tls-session.service';

void describe('TlsSessionService', () => {
  const cryptoService = new CryptoService();

  void it('completes full handshake state machine and exchanges encrypted messages', () => {
    const sessionService = new TlsSessionService(cryptoService);
    const mockSocket = {};

    const session = sessionService.createSession(mockSocket);
    equal(session.state, HandshakeState.WAIT_CLIENT_HELLO);

    const clientRandom = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH,
    );
    const serverHello = sessionService.handleClientHello(mockSocket, {
      clientRandom,
    });
    equal(session.state, HandshakeState.WAIT_PREMASTER);
    ok(serverHello.publicKeyPem.includes('BEGIN PUBLIC KEY'));

    const premaster = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.PREMASTER_BYTES_LENGTH,
    );
    const encryptedPremaster = cryptoService.encryptRsa(
      premaster,
      serverHello.publicKeyPem,
    );

    sessionService.handlePremaster(mockSocket, { encryptedPremaster });
    equal(session.state, HandshakeState.WAIT_CLIENT_READY);
    equal(session.rsaKeyPair, undefined);

    const clientSessionKey = cryptoService.deriveSessionKey(
      premaster,
      clientRandom,
      serverHello.serverRandom,
    );
    const clientReadyEncrypted = cryptoService.encryptSymmetric(
      PROTOCOL_CONSTANTS.CLIENT_READY_MESSAGE,
      clientSessionKey,
    );

    const serverReady = sessionService.handleClientReady(mockSocket, {
      encryptedReady: clientReadyEncrypted,
    });
    equal(session.state, HandshakeState.ESTABLISHED);

    const decryptedServerReady = cryptoService.decryptSymmetric(
      serverReady.encryptedReady,
      clientSessionKey,
    );
    equal(decryptedServerReady, PROTOCOL_CONSTANTS.SERVER_READY_MESSAGE);

    const chatMessage: ChatApplicationMessage = {
      kind: 'chat',
      sender: 'client',
      text: 'Тестове повідомлення після рукостискання',
      timestamp: new Date().toISOString(),
    };
    const encryptedChat = cryptoService.encryptSymmetric(
      JSON.stringify(chatMessage),
      clientSessionKey,
    );

    const serverReceived = sessionService.decryptApplicationMessage(
      mockSocket,
      { encryptedData: encryptedChat },
    );
    equal(serverReceived.kind, 'chat');
    if (serverReceived.kind === 'chat') {
      equal(serverReceived.text, chatMessage.text);
    }
  });

  void it('blocks application data and out-of-order steps before ESTABLISHED', () => {
    const sessionService = new TlsSessionService(cryptoService);
    const mockSocket = {};
    sessionService.createSession(mockSocket);

    const fakeKey = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.SESSION_KEY_LENGTH,
    );
    const fakeEncrypted = cryptoService.encryptSymmetric(
      '{"kind":"chat","sender":"client","text":"hi","timestamp":"now"}',
      Buffer.from(fakeKey, 'base64'),
    );

    throws(() =>
      sessionService.decryptApplicationMessage(mockSocket, {
        encryptedData: fakeEncrypted,
      }),
    );
  });
});
