// Menggunakan 'crypto' library bawaan Node.js
const crypto = require('crypto');

// Algoritma yang digunakan
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 16; // 16 bytes untuk IV (Initialization Vector)

// Ambil Kunci Rahasia dari Vercel Environment Variable
// KITA HARUS MENGGUNAKAN KUNCI DALAM FORMAT HEXADECIMAL
const SECRET_KEY_HEX = process.env.DECRYPTION_KEY;

module.exports = async (request, response) => {
  // 1. Periksa Kunci Rahasia
  if (!SECRET_KEY_HEX) {
    return response.status(500).json({ error: 'Kunci rahasia server tidak diatur.' });
  }

  // Ubah kunci dari Hex ke Buffer (format biner)
  const key = Buffer.from(SECRET_KEY_HEX, 'hex');
  
  // Periksa panjang kunci (HARUS 32 bytes untuk AES-256)
  if (key.length !== 32) {
     return response.status(500).json({ error: 'Konfigurasi kunci server tidak valid.' });
  }

  // 2. Ambil teks yang ingin dienkripsi dari body POST
  const { text } = request.body;
  if (!text) {
    return response.status(400).json({ error: 'Membutuhkan "text" di dalam body.' });
  }

  try {
    // 3. Proses Enkripsi
    // Buat IV acak baru setiap kali enkripsi
    const iv = crypto.randomBytes(IV_LENGTH);
    
    // Buat cipher
    const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
    
    // Enkripsi teks
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    
    // Dapatkan "auth tag" (penting untuk keamanan GCM)
    const authTag = cipher.getAuthTag();

    // 4. Gabungkan IV, Auth Tag, dan Teks Terenkripsi
    // Kita gabungkan ketiganya dengan ":" agar bisa dipisah saat dekripsi
    // Kita ubah semuanya ke Hex agar mudah disimpan/ditransfer
    const combinedData = `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted}`;

    // 5. Kirim kembali data yang sudah terenkripsi
    response.status(200).json({
      encryptedData: combinedData
    });

  } catch (error) {
    console.error(error);
    response.status(500).json({ error: 'Proses enkripsi gagal.' });
  }
};
