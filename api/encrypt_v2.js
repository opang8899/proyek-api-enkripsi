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

  // 2. Ambil teks asli dari body
  const { text } = request.body;
  if (!text) {
    return response.status(400).json({ error: 'Membutuhkan "text" di dalam body.' });
  }

  try {
    // 3. Proses Enkripsi
    const iv = crypto.randomBytes(IV_LENGTH);
    const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
    
    // Gabungkan hasil enkripsi jadi satu buffer
    const encrypted = Buffer.concat([
      cipher.update(text, 'utf8'),
      cipher.final()
    ]);
    
    const authTag = cipher.getAuthTag();
    
    // 4. Gabungkan IV, AuthTag, dan Data Terenkripsi
    // Format: [IV (16 bytes)][AuthTag (16 bytes)][Data Terenkripsi]
    const combinedBuffer = Buffer.concat([iv, authTag, encrypted]);
    
    // 5. Ubah buffer gabungan menjadi string Base64URL
    // Base64URL aman digunakan di URL (mengganti '+' dengan '-' dan '/' dengan '_')
    const encryptedBase64Url = combinedBuffer.toString('base64url');

    // 6. Kirim kembali dalam format yang Anda inginkan
    response.status(200).json({
      name: "crypto",
      type: "encrypt_result",
      xdata: encryptedBase64Url,
      xtime: Date.now().toString() // Waktu server saat ini
    });

  } catch (error) {
    console.error(error);
    response.status(500).json({ error: 'Proses enkripsi gagal.' });
  }
};
