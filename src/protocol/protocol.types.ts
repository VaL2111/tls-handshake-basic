export const PROTOCOL_CONSTANTS = {
  RANDOM_BYTES_LENGTH: 32,
  PREMASTER_BYTES_LENGTH: 48,
  SESSION_KEY_LENGTH: 32,
  RSA_MODULUS_BITS: 2048,
  AES_ALGORITHM: 'aes-256-gcm',
  AES_IV_LENGTH: 12,
  AES_AUTH_TAG_LENGTH: 16,
  HKDF_DIGEST: 'sha256',
  HKDF_INFO: 'tls-handshake-basic-session-key',
  CLIENT_READY_MESSAGE: 'READY:CLIENT',
  SERVER_READY_MESSAGE: 'READY:SERVER',
} as const;

export enum HandshakeState {
  WAIT_CLIENT_HELLO = 'WAIT_CLIENT_HELLO',
  WAIT_PREMASTER = 'WAIT_PREMASTER',
  WAIT_CLIENT_READY = 'WAIT_CLIENT_READY',
  ESTABLISHED = 'ESTABLISHED',
}

export enum TlsEvent {
  CLIENT_HELLO = 'tls:client_hello',
  SERVER_HELLO = 'tls:server_hello',
  PREMASTER = 'tls:premaster',
  CLIENT_READY = 'tls:client_ready',
  SERVER_READY = 'tls:server_ready',
  SECURE_DATA = 'tls:secure_data',
  ERROR = 'tls:error',
}

export interface RsaKeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
}

export interface EncryptedPayload {
  iv: string;
  ciphertext: string;
  authTag: string;
}

export interface ClientHelloPayload {
  clientRandom: string;
}

export interface ServerHelloPayload {
  serverRandom: string;
  publicKeyPem: string;
}

export interface PremasterPayload {
  encryptedPremaster: string;
}

export interface ReadyPayload {
  encryptedReady: EncryptedPayload;
}

export interface SecureDataPayload {
  encryptedData: EncryptedPayload;
}

export interface TlsErrorPayload {
  message: string;
}

export interface ChatApplicationMessage {
  kind: 'chat';
  sender: 'client' | 'server';
  text: string;
  timestamp: string;
}

export interface FileTransferApplicationMessage {
  kind: 'file';
  filename: string;
  content: string;
  timestamp: string;
}

export interface FileAckApplicationMessage {
  kind: 'file_ack';
  filename: string;
  savedBytes: number;
  timestamp: string;
}

export type ApplicationMessage =
  | ChatApplicationMessage
  | FileTransferApplicationMessage
  | FileAckApplicationMessage;

export interface WsEnvelope<T = unknown> {
  event: TlsEvent;
  data: T;
}
