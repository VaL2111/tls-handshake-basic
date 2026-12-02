import { Injectable } from '@nestjs/common';
import {
  constants,
  createCipheriv,
  createDecipheriv,
  generateKeyPairSync,
  hkdfSync,
  privateDecrypt,
  publicEncrypt,
  randomBytes,
} from 'node:crypto';
import {
  EncryptedPayload,
  PROTOCOL_CONSTANTS,
  RsaKeyPair,
} from '../protocol/protocol.types';

@Injectable()
export class CryptoService {
  generateRandomBase64(byteLength: number): string {
    return randomBytes(byteLength).toString('base64');
  }

  generateRsaKeyPair(): RsaKeyPair {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', {
      modulusLength: PROTOCOL_CONSTANTS.RSA_MODULUS_BITS,
      publicKeyEncoding: {
        type: 'spki',
        format: 'pem',
      },
      privateKeyEncoding: {
        type: 'pkcs8',
        format: 'pem',
      },
    });

    return {
      publicKeyPem: publicKey,
      privateKeyPem: privateKey,
    };
  }

  encryptRsa(dataBase64: string, publicKeyPem: string): string {
    const plaintextBuffer = Buffer.from(dataBase64, 'base64');

    const encryptedBuffer = publicEncrypt(
      {
        key: publicKeyPem,
        padding: constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256',
      },
      plaintextBuffer,
    );

    return encryptedBuffer.toString('base64');
  }

  decryptRsa(encryptedBase64: string, privateKeyPem: string): string {
    const encryptedBuffer = Buffer.from(encryptedBase64, 'base64');

    const decryptedBuffer = privateDecrypt(
      {
        key: privateKeyPem,
        padding: constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256',
      },
      encryptedBuffer,
    );

    return decryptedBuffer.toString('base64');
  }

  deriveSessionKey(
    premasterBase64: string,
    clientRandomBase64: string,
    serverRandomBase64: string,
  ): Buffer {
    const premaster = Buffer.from(premasterBase64, 'base64');
    const clientRandom = Buffer.from(clientRandomBase64, 'base64');
    const serverRandom = Buffer.from(serverRandomBase64, 'base64');

    if (premaster.length !== PROTOCOL_CONSTANTS.PREMASTER_BYTES_LENGTH) {
      throw new Error('Invalid premaster secret length');
    }
    if (
      clientRandom.length !== PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH ||
      serverRandom.length !== PROTOCOL_CONSTANTS.RANDOM_BYTES_LENGTH
    ) {
      throw new Error('Invalid client or server random length');
    }

    const salt = Buffer.concat([clientRandom, serverRandom]);
    const derivedArrayBuffer = hkdfSync(
      PROTOCOL_CONSTANTS.HKDF_DIGEST,
      premaster,
      salt,
      PROTOCOL_CONSTANTS.HKDF_INFO,
      PROTOCOL_CONSTANTS.SESSION_KEY_LENGTH,
    );

    return Buffer.from(derivedArrayBuffer);
  }

  encryptSymmetric(plaintext: string, sessionKey: Buffer): EncryptedPayload {
    if (sessionKey.length !== PROTOCOL_CONSTANTS.SESSION_KEY_LENGTH) {
      throw new Error('Invalid AES-256 session key length');
    }

    const iv = randomBytes(PROTOCOL_CONSTANTS.AES_IV_LENGTH);
    const cipher = createCipheriv(
      PROTOCOL_CONSTANTS.AES_ALGORITHM,
      sessionKey,
      iv,
      { authTagLength: PROTOCOL_CONSTANTS.AES_AUTH_TAG_LENGTH },
    );

    const encrypted = Buffer.concat([
      cipher.update(plaintext, 'utf8'),
      cipher.final(),
    ]);
    const authTag = cipher.getAuthTag();

    return {
      iv: iv.toString('base64'),
      ciphertext: encrypted.toString('base64'),
      authTag: authTag.toString('base64'),
    };
  }

  decryptSymmetric(payload: EncryptedPayload, sessionKey: Buffer): string {
    if (sessionKey.length !== PROTOCOL_CONSTANTS.SESSION_KEY_LENGTH) {
      throw new Error('Invalid AES-256 session key length');
    }

    const iv = Buffer.from(payload.iv, 'base64');
    const ciphertext = Buffer.from(payload.ciphertext, 'base64');
    const authTag = Buffer.from(payload.authTag, 'base64');

    if (iv.length !== PROTOCOL_CONSTANTS.AES_IV_LENGTH) {
      throw new Error('Invalid GCM initialization vector length');
    }
    if (authTag.length !== PROTOCOL_CONSTANTS.AES_AUTH_TAG_LENGTH) {
      throw new Error('Invalid GCM authentication tag length');
    }

    const decipher = createDecipheriv(
      PROTOCOL_CONSTANTS.AES_ALGORITHM,
      sessionKey,
      iv,
      { authTagLength: PROTOCOL_CONSTANTS.AES_AUTH_TAG_LENGTH },
    );
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]);

    return decrypted.toString('utf8');
  }
}
