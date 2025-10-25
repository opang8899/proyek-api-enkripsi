// Menggunakan 'crypto' library bawaan Node.js
const crypto = require('crypto');

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 16; // 16 bytes untuk IV
const AUTH_TAG_LENGTH = 16; // 16 bytes untuk Auth Tag GCM
const SECRET_KEY_HEX = process.env.DECRYPTION_KEY;

module.exports = async (request, response) => {
  // 1. Periksa Kunci Rahasia
  if (!SECRET_KEY_HEX) {
    return response.status(500).json({ error: 'Kunci rahasia server tidak diatur.' });
  }
  const key = Buffer.from(SECRET_KEY_HEX, 'hex');

  // 2. Ambil seluruh body JSON
  const body = request.body;

  // 3. Validasi format input
  if (!body || body.name !== 'crypto' || body.type !== 'decrypt' || !body.xdata || !body.xtime) {
    return response.status(400).json({ 
      error: 'Format JSON tidak valid. Harapkan: {"name":"crypto", "type":"decrypt", "xdata":"...", "xtime":"..."}' 
    });
  }

  try {
    // 4. Ambil xdata dan ubah dari Base64URL ke Buffer
    const combinedBuffer = Buffer.from(body.xdata, 'base64url');

    // 5. Pisahkan kembali buffer gabungan
    // Format: [IV (16 bytes)][AuthTag (16 bytes)][Data Terenkripsi]
    
    const iv = combinedBuffer.subarray(0, IV_LENGTH);
    const authTag = combinedBuffer.subarray(IV_LENGTH, IV_LENGTH + AUTH_TAG_LENGTH);
    const encryptedText = combinedBuffer.subarray(IV_LENGTH + AUTH_TAG_LENGTH);

    // 6. Proses Dekripsi
    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);
    
    const decrypted = Buffer.concat([
      decipher.update(encryptedText),
      decipher.final()
    ]);
    
    // 7. Kirim kembali hasil dekripsi
    response.status(200).json({
      decryptedText: decrypted.toString('utf8'),
      original_xtime: body.xtime // Kirim kembali xtime aslinya
    });

  } catch (error) {
    // Ini akan gagal jika kunci salah atau data korup
    console.error(error);
    response.status(500).json({ error: 'Dekripsi gagal. Kunci salah atau data korup.' });
  }
};
