#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Descifra localmente un paquete de aviso cifrado (formato BSAV v2, o legado v1 con --allow-v1).
 *
 * Uso:
 *   node scripts/decrypt-aviso.mjs <archivo.b64 | archivo.bin | -> [--key private-key.pem] [--allow-v1]
 */

const HEADER_LEN = 14;
const WRAPPED_KEY_LEN = 512;
const IV_LEN = 12;
const GCM_TAG_LEN = 16;
const AES_KEY_LEN = 32;
const BSAV_V2_LEN = 12_842;

function parseArgs(argv) {
  let input = null;
  let keyPath = path.resolve(process.cwd(), 'private-key.pem');
  let allowLegacyV1 = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--key' && argv[i + 1]) {
      keyPath = path.resolve(process.cwd(), argv[++i]);
    } else if (arg === '--allow-v1') {
      allowLegacyV1 = true;
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Uso: node scripts/decrypt-aviso.mjs <archivo.b64|archivo.bin|-> [--key private-key.pem] [--allow-v1]',
      );
      process.exit(0);
    } else if (!input) {
      input = arg;
    }
  }
  if (!input) {
    console.error('ERROR: Indicá la ruta del paquete cifrado (o "-" para leer Base64 desde stdin).');
    process.exit(1);
  }
  return { input, keyPath, allowLegacyV1 };
}

function decodePacketBuffer(rawBuf) {
  if (
    rawBuf.length >= 4 &&
    rawBuf[0] === 0x42 &&
    rawBuf[1] === 0x53 &&
    rawBuf[2] === 0x41 &&
    rawBuf[3] === 0x56
  ) {
    return rawBuf;
  }
  const asText = (
    rawBuf.length >= 2 && rawBuf[0] === 0xff && rawBuf[1] === 0xfe
      ? rawBuf.subarray(2).toString('utf16le')
      : rawBuf.toString('utf8')
  )
    .replace(/^\uFEFF/, '')
    .trim();
  if (/^[A-Za-z0-9+/=\s]+$/.test(asText) && asText.length >= 700) {
    return Buffer.from(asText.replace(/\s+/g, ''), 'base64');
  }
  return rawBuf;
}

export function decryptTipPacket(packetBuf, privateKeyPem, expectedKidHex = null, { allowLegacyV1 = false } = {}) {
  const buf = decodePacketBuffer(Buffer.isBuffer(packetBuf) ? packetBuf : Buffer.from(packetBuf));

  const isBsav =
    buf.length >= HEADER_LEN + WRAPPED_KEY_LEN + IV_LEN + GCM_TAG_LEN &&
    buf[0] === 0x42 &&
    buf[1] === 0x53 &&
    buf[2] === 0x41 &&
    buf[3] === 0x56;

  if (isBsav) {
    const version = buf[4];
    const flags = buf[5];
    if (version !== 2 || flags !== 0 || buf.length !== BSAV_V2_LEN) {
      throw new Error(`Versión, flags o tamaño BSAV no soportado (v=${version}, flags=${flags}, bytes=${buf.length})`);
    }
    const header = buf.subarray(0, HEADER_LEN);
    const packetKid = header.subarray(6, 14).toString('hex');
    if (expectedKidHex && packetKid !== expectedKidHex) {
      throw new Error(
        `El paquete fue cifrado con kid=${packetKid}, pero la clave actual corresponde a kid=${expectedKidHex}`,
      );
    }

    const wrappedKey = buf.subarray(HEADER_LEN, HEADER_LEN + WRAPPED_KEY_LEN);
    const iv = buf.subarray(HEADER_LEN + WRAPPED_KEY_LEN, HEADER_LEN + WRAPPED_KEY_LEN + IV_LEN);
    const encWithTag = buf.subarray(HEADER_LEN + WRAPPED_KEY_LEN + IV_LEN);
    const ciphertext = encWithTag.subarray(0, encWithTag.length - GCM_TAG_LEN);
    const authTag = encWithTag.subarray(encWithTag.length - GCM_TAG_LEN);

    const rawAesKey = crypto.privateDecrypt(
      {
        key: privateKeyPem,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256',
      },
      wrappedKey,
    );

    try {
      if (rawAesKey.length !== AES_KEY_LEN) {
        throw new Error('Longitud de clave simétrica envuelta inválida');
      }
      const decipher = crypto.createDecipheriv('aes-256-gcm', rawAesKey, iv);
      decipher.setAAD(header);
      decipher.setAuthTag(authTag);
      const paddedFrame = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

      const msgLen = (paddedFrame[0] << 8) | paddedFrame[1];
      if (msgLen <= 0 || msgLen > paddedFrame.length - 2) {
        throw new Error('Longitud interna del paquete inválida');
      }
      for (let i = 2 + msgLen; i < paddedFrame.length; i++) {
        if (paddedFrame[i] !== 0) {
          throw new Error('Relleno interno no nulo detectado');
        }
      }
      const jsonStr = paddedFrame.subarray(2, 2 + msgLen).toString('utf8');
      return { version: 2, kid: packetKid, data: JSON.parse(jsonStr) };
    } finally {
      rawAesKey.fill(0);
    }
  }

  if (!allowLegacyV1) {
    throw new Error('Cabecera mágica BSAV v2 ausente (usá --allow-v1 solo para paquetes históricos v1)');
  }

  if (buf.length < WRAPPED_KEY_LEN + IV_LEN + GCM_TAG_LEN + 2) {
    throw new Error('Paquete cifrado v1 truncado o inválido');
  }
  const wrappedKey = buf.subarray(0, WRAPPED_KEY_LEN);
  const iv = buf.subarray(WRAPPED_KEY_LEN, WRAPPED_KEY_LEN + IV_LEN);
  const encWithTag = buf.subarray(WRAPPED_KEY_LEN + IV_LEN);
  const ciphertext = encWithTag.subarray(0, encWithTag.length - GCM_TAG_LEN);
  const authTag = encWithTag.subarray(encWithTag.length - GCM_TAG_LEN);

  const rawAesKey = crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    wrappedKey,
  );
  try {
    if (rawAesKey.length !== AES_KEY_LEN) {
      throw new Error('Longitud de clave simétrica envuelta inválida');
    }
    const decipher = crypto.createDecipheriv('aes-256-gcm', rawAesKey, iv);
    decipher.setAuthTag(authTag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    return { version: 1, kid: null, data: JSON.parse(plain) };
  } finally {
    rawAesKey.fill(0);
  }
}

if (
  import.meta.url === `file://${path.resolve(process.argv[1] || '').replace(/\\/g, '/')}` ||
  process.argv[1]?.endsWith('decrypt-aviso.mjs')
) {
  const { input, keyPath, allowLegacyV1 } = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(keyPath)) {
    console.error(`ERROR: No se encontró la clave privada en ${keyPath}`);
    process.exit(1);
  }
  const privPem = fs.readFileSync(keyPath, 'utf8');
  const rawInput = input === '-' ? fs.readFileSync(0) : fs.readFileSync(path.resolve(process.cwd(), input));
  const privObj = crypto.createPrivateKey(privPem);
  const pubJwk = crypto.createPublicKey(privObj).export({ format: 'jwk' });
  const expectedKid = crypto.createHash('sha256').update(pubJwk.n, 'utf8').digest('hex').slice(0, 16);

  const result = decryptTipPacket(rawInput, privPem, expectedKid, { allowLegacyV1 });
  console.log(JSON.stringify(result, null, 2));
}
