import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Genera un par de claves RSA-OAEP (4096 bits, SHA-256) para el buzón cifrado.
 * - La clave pública JWK se guarda en src/data/tip-public-key.json (se sube al repo).
 * - La clave privada PEM se guarda en private-key.pem (ignorada por Git; guardala en un gestor seguro).
 */
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 4096,
  publicKeyEncoding: { type: 'spki', format: 'jwk' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const pubOut = {
  ...publicKey,
  alg: 'RSA-OAEP-256',
  ext: true,
  key_ops: ['wrapKey'],
  generatedAt: new Date().toISOString(),
};

const pubPath = path.resolve(process.cwd(), 'src', 'data', 'tip-public-key.json');
const privPath = path.resolve(process.cwd(), 'private-key.pem');

fs.mkdirSync(path.dirname(pubPath), { recursive: true });
fs.writeFileSync(pubPath, JSON.stringify(pubOut, null, 2) + '\n', 'utf-8');
fs.writeFileSync(privPath, privateKey, { encoding: 'utf-8', mode: 0o600 });

console.log(`Clave pública escrita en: ${pubPath}`);
console.log(`Clave privada escrita en: ${privPath} (NO subir a Git; resguardar fuera del repositorio).`);
