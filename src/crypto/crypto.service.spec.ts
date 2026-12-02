import {
  deepEqual,
  equal,
  notDeepEqual,
  notEqual,
  throws,
} from 'node:assert/strict';
import { describe, it } from 'node:test';
import { PROTOCOL_CONSTANTS } from '../protocol/protocol.types';
import { CryptoService } from './crypto.service';

void describe('CryptoService', () => {
  const cryptoService = new CryptoService();
  const rsaKeyPair = cryptoService.generateRsaKeyPair();

  void it('encrypts and decrypts premaster secret using RSA-OAEP', () => {
    const premaster = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.PREMASTER_BYTES_LENGTH,
    );

    const encrypted = cryptoService.encryptRsa(
      premaster,
      rsaKeyPair.publicKeyPem,
    );
    notEqual(encrypted, premaster);

    const decrypted = cryptoService.decryptRsa(
      encrypted,
      rsaKeyPair.privateKeyPem,
    );
    equal(decrypted, premaster);
  });

  void it('derives identical session keys only when all three handshake inputs match', () => {
    const clientRandom = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH,
    );
    const serverRandom = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH,
    );
    const otherServerRandom = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH,
    );
    const premaster = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.PREMASTER_BYTES_LENGTH,
    );

    const clientKey = cryptoService.deriveSessionKey(
      premaster,
      clientRandom,
      serverRandom,
    );
    const serverKey = cryptoService.deriveSessionKey(
      premaster,
      clientRandom,
      serverRandom,
    );
    const replayedSessionKey = cryptoService.deriveSessionKey(
      premaster,
      clientRandom,
      otherServerRandom,
    );

    equal(clientKey.length, PROTOCOL_CONSTANTS.SESSION_KEY_LENGTH);
    deepEqual(clientKey, serverKey);
    notDeepEqual(clientKey, replayedSessionKey);
  });

  void it('encrypts symmetrically with AES-256-GCM and rejects tampered ciphertext', () => {
    const clientRandom = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH,
    );
    const serverRandom = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH,
    );
    const premaster = cryptoService.generateRandomBase64(
      PROTOCOL_CONSTANTS.PREMASTER_BYTES_LENGTH,
    );
    const sessionKey = cryptoService.deriveSessionKey(
      premaster,
      clientRandom,
      serverRandom,
    );

    const plaintext = 'Секретне повідомлення через TLS-канал';
    const encrypted = cryptoService.encryptSymmetric(plaintext, sessionKey);
    const decrypted = cryptoService.decryptSymmetric(encrypted, sessionKey);

    equal(decrypted, plaintext);

    const tamperedBytes = Buffer.from(encrypted.ciphertext, 'base64');
    tamperedBytes[0] ^= 0xff;

    throws(() =>
      cryptoService.decryptSymmetric(
        {
          ...encrypted,
          ciphertext: tamperedBytes.toString('base64'),
        },
        sessionKey,
      ),
    );
  });
});
