import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * Genera un par de claves RSA-OAEP (4096 bits, SHA-256) para el buzón cifrado.
 * - La clave pública JWK (con identificador `kid`) se guarda en src/data/tip-public-key.json.
 * - La clave privada PEM se guarda en private-key.pem con permisos restringidos al usuario actual.
 * - Por seguridad, no sobrescribe una clave privada existente salvo que se pase `--force`.
 */
const force = process.argv.includes('--force');
const pubPath = path.resolve(process.cwd(), 'src', 'data', 'tip-public-key.json');
const privPath = path.resolve(process.cwd(), 'private-key.pem');

if (fs.existsSync(privPath) && !force) {
  console.error(
    `ERROR: Ya existe ${privPath}. Sobrescribirla impediría descifrar avisos pendientes en KV. Resguardala primero y usá "npm run keygen -- --force" si deseás rotarla.`,
  );
  process.exit(1);
}

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 4096,
  publicKeyEncoding: { type: 'spki', format: 'jwk' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const kid = crypto.createHash('sha256').update(publicKey.n, 'utf8').digest('hex').slice(0, 16);

const pubOut = {
  ...publicKey,
  kid,
  alg: 'RSA-OAEP-256',
  ext: true,
  key_ops: ['wrapKey'],
  generatedAt: new Date().toISOString(),
};

fs.mkdirSync(path.dirname(pubPath), { recursive: true });
fs.writeFileSync(privPath, privateKey, {
  encoding: 'utf-8',
  mode: 0o600,
  flag: force ? 'w' : 'wx',
});

if (process.platform === 'win32') {
  try {
    let principal = os.userInfo().username;
    try {
      const who = execFileSync('whoami', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      if (who) principal = who;
    } catch {}
    execFileSync('icacls', [privPath, '/inheritance:r', '/grant:r', `${principal}:F`], {
      stdio: 'ignore',
    });
  } catch {
    console.warn(
      'AVISO: No se pudieron restringir automáticamente las ACL de NTFS con icacls; mové private-key.pem a un almacén cifrado de inmediato.',
    );
  }
} else {
  fs.chmodSync(privPath, 0o600);
}

fs.writeFileSync(pubPath, JSON.stringify(pubOut, null, 2) + '\n', 'utf-8');

console.log(`Clave pública escrita en: ${pubPath} (kid: ${kid})`);
console.log(`Clave privada escrita en: ${privPath} (NO subir a Git; resguardar fuera del repositorio).`);
